"""Subprocess runner for external scanners (ST-011; THREAT_MODEL B4, TT-010, TT-011).

Process separation is NOT a sandbox. What this module enforces:

* the executable is an explicit path to a regular file (no PATH lookup, no
  link), identified by its SHA-256;
* argv list, never a shell; stdin is closed; the environment is minimal;
* the working directory is a private, empty directory;
* a hard timeout kills the process; stdout and stderr go to files in the
  private directory and are size-capped after the run;
* on POSIX, best-effort CPU, file-size and core-dump limits (ADR-008);
  Windows has no per-process limit here (Job Objects deferred).

Every failure raises ToolFailure; callers map it to ERROR (fail closed).
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator, Sequence

MAX_EXECUTABLE_BYTES = 512 * 1024 * 1024
DEFAULT_OUTPUT_CAP = 16 * 1024 * 1024


class ToolFailure(RuntimeError):
    """The tool could not produce a trustworthy result. `code` is tool-authored."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class ToolUnusable(ValueError):
    """The configured executable cannot be used at all (usage error, exit 2)."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class Executable:
    path: str
    sha256: str


@dataclass(frozen=True, slots=True)
class ToolRun:
    returncode: int
    stdout: bytes
    stderr: bytes


def resolve_executable(path: str | os.PathLike[str]) -> Executable:
    """Accept only an existing regular file (not a link); return its absolute path and digest."""
    path = os.path.abspath(os.fspath(path))
    try:
        st = os.lstat(path)
    except OSError:
        raise ToolUnusable("executable_not_found") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or getattr(st, "st_reparse_tag", 0):
        raise ToolUnusable("executable_not_regular_file")
    if st.st_size > MAX_EXECUTABLE_BYTES:
        raise ToolUnusable("executable_too_large")
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        raise ToolUnusable("executable_unreadable") from None
    return Executable(path, digest.hexdigest())


def minimal_env(workdir: str) -> dict[str, str]:
    """No inherited variables except what the OS loader needs (Windows)."""
    env = {"HOME": workdir, "TMPDIR": workdir, "TEMP": workdir, "TMP": workdir}
    if os.name == "nt":
        env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", r"C:\Windows")
    return env


def _posix_limits(cpu_seconds: int, max_file_bytes: int):  # pragma: no cover - POSIX only
    def apply() -> None:
        import resource

        for limit, value in ((resource.RLIMIT_CPU, cpu_seconds), (resource.RLIMIT_FSIZE, max_file_bytes),
                             (resource.RLIMIT_CORE, 0)):
            try:
                resource.setrlimit(limit, (value, value))
            except (ValueError, OSError):
                pass  # best effort (ADR-008)

    return apply


@contextmanager
def private_dir() -> Iterator[str]:
    """A fresh directory readable only by the current user, removed afterwards."""
    path = tempfile.mkdtemp(prefix="skilltrust-")
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def run_tool(
    exe: Executable,
    args: Sequence[str],
    workdir: str,
    *,
    timeout_s: float,
    output_cap: int = DEFAULT_OUTPUT_CAP,
) -> ToolRun:
    """Run `exe args` with cwd `workdir` (empty, private). Raise ToolFailure on timeout or oversized output."""
    cwd = os.path.join(workdir, "cwd")
    os.makedirs(cwd, exist_ok=True)
    out_path, err_path = os.path.join(workdir, "stdout.bin"), os.path.join(workdir, "stderr.bin")
    kwargs: dict = {}
    if os.name == "posix":  # pragma: no cover - exercised on POSIX CI
        kwargs["preexec_fn"] = _posix_limits(int(timeout_s) + 5, output_cap + 1)
    else:
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    with open(out_path, "xb") as out, open(err_path, "xb") as err:
        try:
            proc = subprocess.Popen(
                [exe.path, *args], stdin=subprocess.DEVNULL, stdout=out, stderr=err, cwd=cwd,
                env=minimal_env(workdir), shell=False, close_fds=True, **kwargs,
            )
        except OSError:
            raise ToolFailure("tool_start_failed") from None
        try:
            returncode = proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise ToolFailure("tool_timeout") from None
    outputs = []
    for path in (out_path, err_path):
        if os.path.getsize(path) > output_cap:
            raise ToolFailure("tool_output_too_large")
        with open(path, "rb") as fh:
            outputs.append(fh.read())
    return ToolRun(returncode, outputs[0], outputs[1])
