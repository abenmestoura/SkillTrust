"""Bounded local directory intake (ST-002, ADR-021).

Reads every regular file once into memory. Links, junctions, reparse points and
special files are rejected, never followed. Nothing is written to disk.

Residual risk (documented, TT-004): a local attacker who can modify the target
directory *while* intake runs may swap a directory between its listing and the
identity re-check. File reads are protected by an identity check on the opened
descriptor, so a swapped file is detected rather than read.
"""

from __future__ import annotations

import hashlib
import os
import stat
import time
import unicodedata
from typing import Callable

from . import _fs
from .model import IntakeError, IntakeRejected, IntakeUsageError, Limits, Signal, Snapshot, SnapshotFile
from .paths import CollisionIndex, check_relpath

# Windows synthesizes execute bits from file extensions; they carry no package
# information, so the executable signal is only recorded on POSIX hosts.
_POSIX_MODES = os.name == "posix"

def intake_directory(
    root: str | os.PathLike[str],
    limits: Limits | None = None,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> Snapshot:
    """Return an in-memory snapshot of `root`, or raise IntakeError (fail closed)."""
    limits = limits or Limits()
    root = os.fspath(root)
    try:
        root_st = _fs.lstat(root)
    except FileNotFoundError:
        raise IntakeUsageError("root_not_found") from None
    except OSError as exc:
        raise IntakeUsageError("root_unreadable", detail=type(exc).__name__) from None
    if _fs.is_link_like(root_st) or not stat.S_ISDIR(root_st.st_mode):
        raise IntakeUsageError("root_not_directory")

    deadline = clock() + limits.max_wall_ms / 1000
    index = CollisionIndex()
    files: list[SnapshotFile] = []
    signals: list[Signal] = []
    total = 0
    entries_seen = 0
    # Directories are also bounded so an empty-directory tree cannot exhaust us.
    max_entries = 2 * limits.max_files

    stack: list[tuple[str, str, os.stat_result]] = [(root, "", root_st)]
    try:
        while stack:
            dir_abs, prefix, dir_st = stack.pop()
            names: list[str] = []
            with os.scandir(dir_abs) as it:
                for entry in it:
                    entries_seen += 1
                    if entries_seen > max_entries:
                        raise IntakeRejected("too_many_entries")
                    names.append(entry.name)
            current = _fs.lstat(dir_abs)
            if _fs.is_link_like(current) or _fs.identity(current) != _fs.identity(dir_st):
                raise IntakeRejected("changed_during_intake", prefix.rstrip("/") or ".")

            subdirs: list[tuple[str, str, os.stat_result]] = []
            for name in sorted(names):
                if clock() > deadline:
                    raise IntakeRejected("time_limit")
                rel = prefix + name
                check_relpath(rel, limits)
                if not unicodedata.is_normalized("NFC", rel):
                    signals.append(Signal("non_nfc_name", rel))
                abs_path = os.path.join(dir_abs, name)
                st = _fs.lstat(abs_path)
                if _fs.is_link_like(st):
                    raise IntakeRejected("link", rel)
                if stat.S_ISDIR(st.st_mode):
                    index.add(rel, is_dir=True)
                    subdirs.append((abs_path, rel + "/", st))
                elif stat.S_ISREG(st.st_mode):
                    index.add(rel, is_dir=False)
                    if len(files) >= limits.max_files:
                        raise IntakeRejected("too_many_files")
                    data = _fs.read_regular(abs_path, rel, st, limits.max_file_bytes)
                    total += len(data)
                    if total > limits.max_total_bytes:
                        raise IntakeRejected("total_too_large")
                    if st.st_nlink > 1:
                        # Bytes were read once, so TOCTOU through the other
                        # link is neutralized; record it as a signal.
                        signals.append(Signal("hardlink", rel))
                    if _POSIX_MODES and st.st_mode & 0o111:
                        signals.append(Signal("executable", rel))
                    files.append(SnapshotFile(rel, data, hashlib.sha256(data).hexdigest()))
                else:
                    raise IntakeRejected("special_file", rel)
            # Push in reverse so directories are visited in sorted order.
            stack.extend(reversed(subdirs))
    except IntakeError:
        raise
    except OSError as exc:
        # Environment failure (permissions, I/O). Not attributed to the target.
        raise IntakeError("io_error", detail=type(exc).__name__) from None

    files.sort(key=lambda f: f.path)  # code-point order == UTF-8 byte order
    signals.sort(key=lambda s: (s.path, s.code))
    return Snapshot(kind="directory", files=tuple(files), signals=tuple(signals))
