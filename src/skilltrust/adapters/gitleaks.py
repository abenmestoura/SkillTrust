"""Gitleaks adapter: secret detection over the package files (ST-011; ADR-033).

Verified 2026-12-01 against Gitleaks v8.30.1 (MIT, LICENSES.md): `gitleaks dir`
scans files; exit code is 0 when nothing is found, `--exit-code` when leaks
are found and 1 on error; a missing target exits 0 with an empty report, so
the scanned byte count logged on stderr is checked against the materialized
bytes (fail closed). Gitleaks skips files it detects as binary (by content
type, e.g. fonts, PDF, archives), so the count must lie between the bytes of
the files without a NUL byte, which it must always scan, and the total
(ST-011c, ADR-035).

Hardening against the target steering the tool:
* files are written with generated flat names (`f00001`...), so target names
  such as `.gitleaks.toml`, `.gitleaksignore` or allowlisted paths never reach
  Gitleaks; path-based Gitleaks rules therefore do not apply (documented FN);
* an explicit `--config` (default rules) overrides any config in the target;
  `-i` points to an empty directory; `--ignore-gitleaks-allow` disables inline
  `gitleaks:allow` suppressions;
* `--redact` is mandatory and the output is rejected if a secret is not
  redacted; Secret, Match and Entropy are never copied into evidence.
"""

from __future__ import annotations

import hashlib
import json
import os
import unicodedata
from dataclasses import dataclass
from typing import Any

from ..canonical import canonicalize
from ..checks.model import STAGE_INTAKE, STAGE_MANIFEST, CheckContext, CheckIncomplete, CheckOutcome, CheckSpec
from ..evidence import evidence_id
from .runner import Executable, ToolFailure, ToolUnusable, private_dir, resolve_executable, run_tool

CHECK_ID = "skilltrust.adapter.gitleaks"
NAME = "gitleaks"
THREAT_ID = "STT-003"
FAMILY = "adapter-secrets"
SEVERITY = "medium"
NATURE = "capability"
TESTED_VERSION = "8.30.1"
LEAK_EXIT = 99
CONFIG = b"# SkillTrust: Gitleaks default rules, never a config from the target.\n[extend]\nuseDefault = true\n"
REDACTED = "REDACTED"
_RULE_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
_VERSION_CHARS = frozenset("0123456789.")


@dataclass(frozen=True, slots=True)
class Gitleaks:
    exe: Executable
    version: str
    timeout_s: float

    @property
    def rule_digest(self) -> str:
        identity = {"executable_sha256": self.exe.sha256, "config_sha256": hashlib.sha256(CONFIG).hexdigest()}
        return hashlib.sha256(canonicalize(identity)).hexdigest()

    @property
    def source(self) -> dict[str, str]:
        return {"kind": "adapter", "name": NAME, "version": self.version}

    def report_entry(self) -> dict[str, Any]:
        return {"name": NAME, "version": self.version, "rule_digest": self.rule_digest}

    def spec(self) -> CheckSpec:
        return CheckSpec(id=CHECK_ID, threat_ids=(THREAT_ID,), run=self.run, requires=(STAGE_INTAKE, STAGE_MANIFEST),
                         executor=tuple(sorted(self.source.items())))

    # --- execution ------------------------------------------------------------

    def _args(self, workdir: str, target: str, config: str) -> list[str]:
        return ["dir", target, "--config", config, "--gitleaks-ignore-path", os.path.join(workdir, "cwd"),
                "--ignore-gitleaks-allow", "--redact", "--no-banner", "--no-color", "--report-format", "json",
                "--report-path", "-", "--exit-code", str(LEAK_EXIT), "--log-level", "info",
                "--max-archive-depth", "0", "--max-target-megabytes", "1024"]

    def run(self, ctx: CheckContext) -> CheckOutcome:
        snapshot, manifest = ctx.snapshot, ctx.manifest
        names: dict[str, tuple[str, str]] = {}  # generated name -> (manifest path, sha256)
        with private_dir() as workdir:
            target = os.path.join(workdir, "in")
            os.mkdir(target)
            digests = {e["path"]: e["sha256"] for e in manifest["entries"]}
            total = text = 0
            for index, f in enumerate(snapshot.files, start=1):
                name = f"f{index:05d}"
                path = unicodedata.normalize("NFC", f.path)
                names[name] = (path, digests[path])
                with open(os.path.join(target, name), "xb") as fh:
                    fh.write(f.data)
                total += len(f.data)
                text += 0 if b"\x00" in f.data else len(f.data)
            config = os.path.join(workdir, "config.toml")
            with open(config, "xb") as fh:
                fh.write(CONFIG)
            try:
                result = run_tool(self.exe, self._args(workdir, target, config), workdir, timeout_s=self.timeout_s)
            except ToolFailure as exc:
                raise CheckIncomplete(f"gitleaks_{exc.code}") from None
            findings = parse_report(result.returncode, result.stdout, result.stderr, text, total)
            evidence = [self._evidence(item, target, names) for item in findings]
        if not evidence:
            return CheckOutcome("PASS", f"Gitleaks {self.version} reported no secret pattern over {total} bytes.")
        return CheckOutcome("FINDING", f"Gitleaks {self.version} reported {len(evidence)} secret pattern match(es); values redacted.",
                            tuple(evidence))

    def _evidence(self, item: dict[str, Any], target: str, names: dict[str, tuple[str, str]]) -> dict[str, Any]:
        reported = os.path.normcase(os.path.normpath(item["File"]))
        name = os.path.basename(reported)
        if name not in names or reported != os.path.normcase(os.path.normpath(os.path.join(target, name))):
            raise CheckIncomplete("gitleaks_unknown_file")
        path, sha = names[name]
        rule = item["RuleID"]
        ev = {
            "file_sha256": sha,
            "path": path,
            "span": {"start_line": item["StartLine"], "end_line": item["EndLine"]},
            "source": {**self.source, "rule_id": f"gitleaks.{rule}", "rule_digest": self.rule_digest},
            "threat_id": THREAT_ID,
            "family": FAMILY,
            "nature": NATURE,
            "severity": SEVERITY,
            "status": "suspected",
            "rationale": f"Gitleaks rule {rule} matched a secret pattern; the value is redacted and not stored.",
        }
        ev["id"] = evidence_id(ev)
        return ev


def scanned_bytes(stderr: bytes) -> int:
    """Parse 'scanned ~N bytes' from the Gitleaks log; raise if absent."""
    text = stderr.decode("utf-8", "replace")
    marker = "scanned ~"
    at = text.find(marker)
    if at < 0 or text.find(marker, at + 1) >= 0:
        raise CheckIncomplete("gitleaks_no_byte_count")
    digits = text[at + len(marker):].split(" ", 1)[0]
    if not digits.isdigit() or len(digits) > 15:
        raise CheckIncomplete("gitleaks_no_byte_count")
    return int(digits)


def _valid_item(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    rule, file = item.get("RuleID"), item.get("File")
    start, end = item.get("StartLine"), item.get("EndLine")
    return (isinstance(rule, str) and 1 <= len(rule) <= 200 and set(rule) <= _RULE_CHARS
            and rule[0] not in "._-" and isinstance(file, str) and 0 < len(file) <= 4096
            and all(isinstance(x, int) and not isinstance(x, bool) for x in (start, end)) and 1 <= start <= end)


def parse_report(returncode: int, stdout: bytes, stderr: bytes, min_bytes: int, max_bytes: int) -> list[dict[str, Any]]:
    """Validate a Gitleaks run and return its findings (fail closed on any doubt)."""
    if returncode not in (0, LEAK_EXIT):
        raise CheckIncomplete(f"gitleaks_exit_{returncode}" if 0 <= returncode < 1000 else "gitleaks_exit_abnormal")
    if not min_bytes <= scanned_bytes(stderr) <= max_bytes:
        raise CheckIncomplete("gitleaks_byte_count_mismatch")
    try:
        items = json.loads(stdout.decode("utf-8"), parse_float=str, parse_constant=str)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise CheckIncomplete("gitleaks_malformed_output") from None
    if not isinstance(items, list) or not all(_valid_item(i) for i in items):
        raise CheckIncomplete("gitleaks_malformed_output")
    # Match may keep context around the redacted value (e.g. "KEY=REDACTED"); it is never copied.
    if any(i.get("Secret") != REDACTED or REDACTED not in str(i.get("Match")) for i in items):
        raise CheckIncomplete("gitleaks_unredacted_output")
    if (returncode == LEAK_EXIT) != bool(items):
        raise CheckIncomplete("gitleaks_exit_output_mismatch")
    return items


def load_gitleaks(path: str | os.PathLike[str], timeout_s: float) -> Gitleaks:
    """Identify the executable and its version; raise ToolUnusable (usage error) otherwise."""
    exe = resolve_executable(path)
    with private_dir() as workdir:
        try:
            result = run_tool(exe, ["version"], workdir, timeout_s=10, output_cap=4096)
        except ToolFailure:
            raise ToolUnusable("gitleaks_version_failed") from None
    version = result.stdout.decode("ascii", "replace").strip().removeprefix("v")
    parts = version.split(".")
    if (result.returncode != 0 or not set(version) <= _VERSION_CHARS or len(parts) != 3
            or not all(p.isdigit() for p in parts) or parts[0] != "8"):
        raise ToolUnusable("gitleaks_unsupported_version")
    return Gitleaks(exe, version, timeout_s)
