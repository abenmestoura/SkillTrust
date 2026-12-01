"""Scan orchestration and JSON report assembly (ST-010; report.schema.json).

`scan()` is the library entry point; the CLI is a thin layer over it
(ARCHITECTURE.md: the core stays independent of the CLI). The report is a
pure function of the target bytes, the policy and the tool version, except
for the optional `run` object, which `report_sha256` excludes (ADR-011).
"""

from __future__ import annotations

import hashlib
import os
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Callable, Sequence

from . import __version__
from .canonical import canonicalize
from .checks import prepare_context, run_checks
from .evidence import EvidenceOptions
from .intake import Limits, intake_directory, intake_zip
from .manifest import manifest_sha256
from .stea import STEA_VERSION, Assessment, Policy, assess
from .taxonomy import TAXONOMY_VERSION

REPORT_SCHEMA = "0.2"
TOOL = {"name": "skilltrust", "version": __version__}

BASE_LIMITATIONS = (
    "Static analysis only: target content is read as data and never executed (ADR-003).",
    "NO_MATERIAL_FINDING means nothing material was observed within the policy scope; it is not evidence that the skill is safe.",
    "Native rules have documented false negatives (RULES.md section 10); false-positive and false-negative rates are not measured before the M4 benchmark.",
    "Static native rules emit suspected evidence only; severities are rule defaults, not confirmed impact.",
)
NO_ADAPTER_LIMITATION = "No external scanner was run; findings come from native rules only."
ADAPTER_LIMITATION = (
    "External scanners run as separate processes on a private temporary copy of the package; process separation is not a sandbox (THREAT_MODEL B4)."
)
EXCERPT_LIMITATION = (
    "Text excerpts are redacted heuristically; a secret in an unrecognized format can still appear in an excerpt."
)


@dataclass(frozen=True, slots=True)
class ScanResult:
    report: dict[str, Any]
    assessment: Assessment

    @property
    def exit_code(self) -> int:
        return self.assessment.exit_code

    @property
    def report_sha256(self) -> str:
        return report_sha256(self.report)


def report_sha256(report: dict[str, Any]) -> str:
    """sha256(JCS(report without 'run')) (report.schema.json)."""
    return hashlib.sha256(canonicalize({k: v for k, v in report.items() if k != "run"})).hexdigest()


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def scan(
    target: str | os.PathLike[str],
    policy: Policy,
    *,
    text_excerpts: bool = False,
    run_metadata: bool = True,
    adapters: Sequence[Any] = (),
    clock: Callable[[], float] = time.monotonic,
) -> ScanResult:
    """Scan a directory or a ZIP file. Usage errors (IntakeUsageError, PolicyError) propagate."""
    started_at = _utc_now()
    start = clock()
    deadline = start + policy.limits["max_wall_ms"] / 1000
    limits = Limits.from_policy(policy.limits)
    kind = "directory" if os.path.isdir(target) else "zip"
    load = intake_directory if kind == "directory" else intake_zip
    ctx = prepare_context(lambda: load(target, limits, clock=clock))
    run = run_checks(
        ctx,
        policy.required_checks,
        [adapter.spec() for adapter in adapters],
        budget_exhausted=lambda: clock() >= deadline,
        evidence_options=EvidenceOptions(text_excerpts=text_excerpts),
    )
    assessment = assess(run.checks, run.evidence, policy)
    snapshot = ctx.snapshot
    unique_evidence = {ev["id"]: ev for ev in run.evidence}
    report: dict[str, Any] = {
        "report_schema": REPORT_SCHEMA,
        "tool": dict(TOOL),
        "manifest_sha256": None if ctx.manifest is None else manifest_sha256(ctx.manifest),
        "intake": {
            "kind": kind,
            "archive_sha256": None if snapshot is None else snapshot.archive_sha256,
            "file_count": 0 if snapshot is None else len(snapshot.files),
            "total_bytes": 0 if snapshot is None else sum(len(f.data) for f in snapshot.files),
        },
        "policy": {"id": policy.id, "version": policy.version, "sha256": policy.sha256},
        "algorithm": {"id": "STEA", "version": STEA_VERSION},
        "taxonomy_version": TAXONOMY_VERSION,
        "adapters": sorted((a.report_entry() for a in adapters), key=lambda e: e["name"]),
        "risk_verdict": assessment.risk_verdict,
        "completeness": assessment.completeness,
        "reasons": list(assessment.reasons),
        "coverage": assessment.coverage,
        "per_threat_coverage": list(assessment.per_threat_coverage),
        "checks": sorted(run.checks, key=lambda c: c["id"]),
        "findings": list(assessment.findings),
        "evidence": [unique_evidence[i] for i in sorted(unique_evidence)],
        "limitations": list(BASE_LIMITATIONS) + ([ADAPTER_LIMITATION] if adapters else [NO_ADAPTER_LIMITATION])
        + ([EXCERPT_LIMITATION] if text_excerpts else []),
    }
    if run_metadata:
        report["run"] = {"started_at": started_at, "duration_ms": max(0, int((clock() - start) * 1000))}
    return ScanResult(report, assessment)
