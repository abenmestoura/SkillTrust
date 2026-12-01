"""Cisco AI Defense skill-scanner adapter (ST-011b; ADR-034).

Verified 2026-12-01 against cisco-ai-skill-scanner 2.3.2 (Apache-2.0,
LICENSES.md), installed in its own virtual environment: `skill-scanner scan DIR
--format json` writes one result object on stdout (status lines go to stderr)
and exits 0 when the scan completes, whatever it found, because no
`--fail-on-severity` is passed; exit 1 means the scan failed.

Network: the default analyzers (static, bytecode, pipeline, correlation) made
no Python-level socket or DNS call under an audit hook, and LLM, VirusTotal,
AI Defense, OSV and the other networked analyzers are only enabled by flags
this adapter never passes. The CEL decision layer, a bundled Go helper
process, is switched off (`--cel-mode off`).

Hardening against the target steering the tool:
* the tool needs SKILL.md and the real layout, so the snapshot is rebuilt with
  its validated relative paths (intake already rejected traversal, reserved
  and case-colliding names) in a private directory;
* the scan policy is the built-in `balanced` preset named on the command line;
  skill-scanner reads no configuration from the scanned directory;
* skill-scanner skips files under a `.git` directory without saying so: such a
  package makes the adapter check incomplete instead of a silent pass;
* tool text (title, description, snippet, metadata) is never copied; evidence
  carries the rule id, mapped threat and the file, without a span, because the
  tool's line numbers are not always file-relative.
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

CHECK_ID = "skilltrust.adapter.skill_scanner"
NAME = "cisco-skill-scanner"
FAMILY = "adapter-skill-scanner"
TESTED_VERSION = "2.3.2"
PRESET = "balanced"
SKILL_MD = "SKILL.md"
CORE_ANALYZERS = frozenset({"static_analyzer", "bytecode", "pipeline", "correlation"})
SEVERITIES = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "informative"}
# skill-scanner ThreatCategory (2.3.2) -> (SkillTrust threat, nature). Unknown categories fail closed.
CATEGORIES: dict[str, tuple[str, str]] = {
    "prompt_injection": ("STT-001", "suspicious_intent"),
    "command_injection": ("STT-004", "capability"),
    "data_exfiltration": ("STT-002", "capability"),
    "unauthorized_tool_use": ("STT-018", "capability"),
    "obfuscation": ("STT-007", "capability"),
    "hardcoded_secrets": ("STT-003", "capability"),
    "social_engineering": ("STT-001", "suspicious_intent"),
    "resource_abuse": ("STT-004", "capability"),
    "policy_violation": ("STT-016", "violation"),
    "malware": ("STT-009", "suspicious_intent"),
    "harmful_content": ("STT-015", "suspicious_intent"),
    "skill_discovery_abuse": ("STT-022", "suspicious_intent"),
    "transitive_trust_abuse": ("STT-012", "suspicious_intent"),
    "autonomy_abuse": ("STT-013", "suspicious_intent"),
    "tool_chaining_abuse": ("STT-002", "capability"),
    "unicode_steganography": ("STT-021", "capability"),
    "supply_chain_attack": ("STT-009", "capability"),
}
THREAT_IDS = tuple(sorted({threat for threat, _ in CATEGORIES.values()}))
_RULE_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
_VERSION_CHARS = frozenset("0123456789.")
MAX_FINDINGS = 10_000


@dataclass(frozen=True, slots=True)
class SkillScanner:
    exe: Executable
    version: str
    timeout_s: float

    @property
    def rule_digest(self) -> str:
        identity = {"executable_sha256": self.exe.sha256, "version": self.version, "args": self._fixed_args()}
        return hashlib.sha256(canonicalize(identity)).hexdigest()

    @property
    def source(self) -> dict[str, str]:
        return {"kind": "adapter", "name": NAME, "version": self.version}

    def report_entry(self) -> dict[str, Any]:
        return {"name": NAME, "version": self.version, "rule_digest": self.rule_digest}

    def spec(self) -> CheckSpec:
        return CheckSpec(id=CHECK_ID, threat_ids=THREAT_IDS, run=self.run, requires=(STAGE_INTAKE, STAGE_MANIFEST),
                         executor=tuple(sorted(self.source.items())))

    # --- execution ------------------------------------------------------------

    @staticmethod
    def _fixed_args() -> list[str]:
        return ["--format", "json", "--policy", PRESET, "--cel-mode", "off"]

    def _args(self, workdir: str, target: str) -> list[str]:
        return ["scan", target, *self._fixed_args()]

    def run(self, ctx: CheckContext) -> CheckOutcome:
        snapshot, manifest = ctx.snapshot, ctx.manifest
        digests = {e["path"]: e["sha256"] for e in manifest["entries"]}
        paths = sorted(unicodedata.normalize("NFC", f.path) for f in snapshot.files)
        if SKILL_MD not in paths:
            raise CheckIncomplete("skill_scanner_no_skill_md")
        if any(".git" in (part.casefold() for part in p.split("/")[:-1]) for p in paths):
            raise CheckIncomplete("skill_scanner_unscanned_git_dir")
        with private_dir() as workdir:
            target = os.path.join(workdir, "skill")
            os.mkdir(target)
            for f in snapshot.files:
                path = unicodedata.normalize("NFC", f.path)
                dest = os.path.join(target, *path.split("/"))
                if os.path.commonpath([target, os.path.abspath(dest)]) != target:
                    raise CheckIncomplete("skill_scanner_bad_path")
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                try:
                    with open(dest, "xb") as fh:
                        fh.write(f.data)
                except OSError:
                    raise CheckIncomplete("skill_scanner_materialize_failed") from None
            try:
                result = run_tool(self.exe, self._args(workdir, target), workdir, timeout_s=self.timeout_s)
            except ToolFailure as exc:
                raise CheckIncomplete(f"skill_scanner_{exc.code}") from None
            findings = parse_report(result.returncode, result.stdout, target)
        resolve = path_resolver(paths)
        evidence: dict[str, dict[str, Any]] = {}
        for item in findings:
            path = resolve(item["file_path"])
            ev = self._evidence(item, path, digests[path])
            evidence.setdefault(ev["id"], ev)  # the tool reports some matches twice
        if not evidence:
            return CheckOutcome("PASS", f"skill-scanner {self.version} reported no finding over {len(paths)} files.")
        ordered = tuple(evidence[k] for k in sorted(evidence))
        return CheckOutcome("FINDING", f"skill-scanner {self.version} reported {len(ordered)} distinct finding(s).",
                            ordered)

    def _evidence(self, item: dict[str, Any], path: str, sha: str) -> dict[str, Any]:
        rule, category = item["rule_id"], item["category"]
        threat, nature = CATEGORIES[category]
        ev = {
            "file_sha256": sha,
            "path": path,
            "span": None,
            "source": {**self.source, "rule_id": f"skill_scanner.{rule}", "rule_digest": self.rule_digest},
            "threat_id": threat,
            "family": FAMILY,
            "nature": nature,
            "severity": SEVERITIES[item["severity"]],
            "status": "suspected",
            "rationale": (f"skill-scanner rule {rule} (category {category}, tool severity {item['severity']}); "
                          "tool text is not copied and the tool's line numbers are not used."),
        }
        ev["id"] = evidence_id(ev)
        return ev


def path_resolver(paths: list[str]):
    """Map a tool-reported path to a snapshot path; raise CheckIncomplete if unknown or ambiguous.

    skill-scanner reports paths relative to the skill root, sometimes with
    backslashes or in lower case (pipeline analyzer); a missing path means the
    package as a whole and is attributed to SKILL.md.
    """
    exact = set(paths)
    caseless: dict[str, list[str]] = {}
    for p in paths:
        caseless.setdefault(p.casefold(), []).append(p)

    def resolve(reported: str | None) -> str:
        if reported is None:
            return SKILL_MD
        candidate = unicodedata.normalize("NFC", reported.replace("\\", "/"))
        if candidate in exact:
            return candidate
        matches = caseless.get(candidate.casefold(), [])
        if len(matches) != 1:
            raise CheckIncomplete("skill_scanner_unknown_file")
        return matches[0]

    return resolve


def _valid_finding(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    rule, file_path = item.get("rule_id"), item.get("file_path")
    return (isinstance(rule, str) and 1 <= len(rule) <= 200 and set(rule) <= _RULE_CHARS and rule[0] not in "._-"
            and item.get("severity") in SEVERITIES and item.get("category") in CATEGORIES
            and (file_path is None or (isinstance(file_path, str) and 0 < len(file_path) <= 4096)))


def _same_dir(reported: Any, target: str) -> bool:
    if not isinstance(reported, str):
        return False
    norm = lambda p: os.path.normcase(os.path.realpath(p))  # noqa: E731
    return norm(reported) == norm(target)


def parse_report(returncode: int, stdout: bytes, target: str) -> list[dict[str, Any]]:
    """Validate a skill-scanner run and return its findings (fail closed on any doubt)."""
    if returncode != 0:
        raise CheckIncomplete(f"skill_scanner_exit_{returncode}" if 0 <= returncode < 1000 else "skill_scanner_exit_abnormal")
    try:
        doc = json.loads(stdout.decode("utf-8"), parse_constant=str)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise CheckIncomplete("skill_scanner_malformed_output") from None
    if not isinstance(doc, dict):
        raise CheckIncomplete("skill_scanner_malformed_output")
    findings = doc.get("findings")
    if (not isinstance(findings, list) or len(findings) > MAX_FINDINGS or doc.get("findings_count") != len(findings)
            or not all(_valid_finding(f) for f in findings)):
        raise CheckIncomplete("skill_scanner_malformed_output")
    if not _same_dir(doc.get("skill_path"), target):
        raise CheckIncomplete("skill_scanner_wrong_target")
    used = doc.get("analyzers_used")
    if not isinstance(used, list) or not CORE_ANALYZERS <= set(u for u in used if isinstance(u, str)):
        raise CheckIncomplete("skill_scanner_analyzer_missing")
    if doc.get("analyzers_failed"):
        raise CheckIncomplete("skill_scanner_analyzer_failed")
    skipped = doc.get("skills_skipped")
    if skipped:
        raise CheckIncomplete("skill_scanner_skill_skipped")
    return findings


def load_skill_scanner(path: str | os.PathLike[str], timeout_s: float) -> SkillScanner:
    """Identify the executable and its version; raise ToolUnusable (usage error) otherwise."""
    exe = resolve_executable(path)
    with private_dir() as workdir:
        try:
            result = run_tool(exe, ["--version"], workdir, timeout_s=60, output_cap=4096)
        except ToolFailure:
            raise ToolUnusable("skill_scanner_version_failed") from None
    return SkillScanner(exe, parse_version(result.returncode, result.stdout), timeout_s)


def parse_version(returncode: int, stdout: bytes) -> str:
    """Return the 2.x.y version from `skill-scanner --version`; raise ToolUnusable otherwise."""
    # argparse prints "<prog> <version>", where prog is argv[0] (a full path on Windows).
    prog, _, version = stdout.decode("utf-8", "replace").strip().rpartition(" ")
    parts = version.split(".")
    if (returncode != 0 or os.path.basename(prog.replace("\\", "/")).removesuffix(".exe") != "skill-scanner"
            or not set(version) <= _VERSION_CHARS or len(parts) != 3 or not all(p.isdigit() for p in parts)
            or parts[0] != "2"):
        raise ToolUnusable("skill_scanner_unsupported_version")
    return version
