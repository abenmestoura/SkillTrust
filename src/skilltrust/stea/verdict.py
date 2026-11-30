"""Two-axis verdict, reasons, coverage and exit code (ST-009; ALGORITHM.md sections 3-6).

Pure function of (check results, evidence, policy): no clock, no I/O, no
floats. Confidence fields are never read (P5).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from ..taxonomy import THREAT_IDS
from .correlate import SteaError, correlate
from .policy import SEVERITY_RANK, Policy

STEA_VERSION = "0.2.0"
RISK_RANK = {"NO_MATERIAL_FINDING": 0, "REVIEW_REQUIRED": 1, "BLOCKED": 2}
EXIT_RISK = {"NO_MATERIAL_FINDING": 0, "REVIEW_REQUIRED": 4, "BLOCKED": 8}
EXIT_INCOMPLETE = 16
# Family of the evidence emitted by the structural checks for target-induced
# intake/parse failures (checks/builtin.py; ALGORITHM.md section 3, P9).
TARGET_FAILURE_FAMILY = "native-structure"
_DEGRADED = {"ERROR": "REQUIRED_CHECK_ERROR", "SKIPPED": "REQUIRED_CHECK_SKIPPED"}


@dataclass(frozen=True, slots=True)
class Assessment:
    findings: tuple[dict[str, Any], ...]
    risk_verdict: str
    completeness: str
    reasons: tuple[dict[str, Any], ...]
    coverage: dict[str, int] | None
    per_threat_coverage: tuple[dict[str, Any], ...]
    exit_code: int
    rank: tuple[int, int, int, int, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithm": {"id": "STEA", "version": STEA_VERSION},
            "findings": list(self.findings),
            "risk_verdict": self.risk_verdict,
            "completeness": self.completeness,
            "reasons": list(self.reasons),
            "coverage": self.coverage,
            "per_threat_coverage": list(self.per_threat_coverage),
            "exit_code": self.exit_code,
            "rank": list(self.rank),
        }


def _reason(code: str, axis: str, refs: Iterable[str] = ()) -> dict[str, Any]:
    return {"code": code, "axis": axis, "refs": sorted(set(refs))}


def _index_checks(checks: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    for check in checks:
        if check["id"] in by_id:
            if by_id[check["id"]] != check:
                raise SteaError("conflicting_check_results")
            continue
        by_id[check["id"]] = check
    return by_id


def _ratio(checks: Iterable[dict[str, Any]]) -> tuple[int, int]:
    planned = completed = 0
    for check in checks:
        if check["status"] == "NOT_APPLICABLE" and check.get("na_rule"):
            continue
        planned += 1
        completed += check["status"] in ("PASS", "FINDING")
    return completed, planned


def _risk(findings: list[dict[str, Any]], policy: Policy) -> tuple[str, list[dict[str, Any]]]:
    live = [f for f in findings if f["status"] != "refuted"]
    block_min = SEVERITY_RANK[policy.block_confirmed_min_severity]
    review_min = SEVERITY_RANK[policy.review_min_severity]
    blocked_rule = [f["id"] for f in live if f["key"]["rule_class"] in policy.block_rules]
    blocked_confirmed = [f["id"] for f in live
                         if f["status"] == "confirmed" and SEVERITY_RANK[f["severity"]] >= block_min]
    material = [f["id"] for f in live if SEVERITY_RANK[f["severity"]] >= review_min]
    reasons = []
    if blocked_rule:
        reasons.append(_reason("BLOCK_RULE_MATCH", "risk", blocked_rule))
    if blocked_confirmed:
        reasons.append(_reason("CONFIRMED_AT_BLOCK_SEVERITY", "risk", blocked_confirmed))
    if material:
        reasons.append(_reason("MATERIAL_FINDING", "risk", material))
    if blocked_rule or blocked_confirmed:
        return "BLOCKED", reasons
    if material:
        return "REVIEW_REQUIRED", reasons
    return "NO_MATERIAL_FINDING", [_reason("NO_MATERIAL_FINDING_IN_SCOPE", "risk")]


def _completeness(by_id: dict[str, dict[str, Any]], findings: list[dict[str, Any]],
                  evidence: dict[str, dict[str, Any]], policy: Policy) -> tuple[str, list[dict[str, Any]]]:
    problems: dict[str, list[str]] = {}
    for check_id in policy.required_checks:
        check = by_id.get(check_id)
        if check is None:
            code = "REQUIRED_CHECK_MISSING"
        elif check["status"] in _DEGRADED:
            code = _DEGRADED[check["status"]]
        elif check["status"] == "NOT_APPLICABLE" and not check.get("na_rule"):
            code = "REQUIRED_CHECK_NA_WITHOUT_RULE"
        else:
            continue
        problems.setdefault(code, []).append(check_id)
    # P9: a target-induced failure is never a complete scan, whatever the policy requires.
    target_failures = [
        f["id"] for f in findings
        if f["status"] != "refuted" and f["key"]["threat_id"] == "STT-024"
        and any(evidence[i]["family"] == TARGET_FAILURE_FAMILY and evidence[i]["status"] != "refuted"
                for i in f["evidence_ids"])
    ]
    if target_failures:
        problems["TARGET_INDUCED_FAILURE"] = target_failures
    if not problems:
        return "COMPLETE", [_reason("ALL_REQUIRED_CHECKS_COMPLETED", "completeness")]
    return "INCOMPLETE", [_reason(code, "completeness", refs) for code, refs in problems.items()]


def _rank(risk: str, findings: list[dict[str, Any]], policy: Policy) -> tuple[int, int, int, int, int]:
    live = [f for f in findings if f["status"] != "refuted"]
    review_min = SEVERITY_RANK[policy.review_min_severity]
    return (
        RISK_RANK[risk],
        max((SEVERITY_RANK[f["severity"]] for f in live if f["status"] == "confirmed"), default=0),
        # All non-refuted findings, so that confirming a finding never lowers the rank (P3).
        max((SEVERITY_RANK[f["severity"]] for f in live), default=0),
        sum(SEVERITY_RANK[f["severity"]] >= review_min for f in live),
        len(findings),
    )


def assess(checks: Iterable[dict[str, Any]], evidence: Iterable[dict[str, Any]], policy: Policy) -> Assessment:
    by_id = _index_checks(checks)
    unique: dict[str, dict[str, Any]] = {}
    for ev in evidence:
        unique.setdefault(ev["id"], ev)
    findings = correlate(unique.values(), policy)
    risk, risk_reasons = _risk(findings, policy)
    completeness, completeness_reasons = _completeness(by_id, findings, unique, policy)
    reasons = sorted(risk_reasons + completeness_reasons, key=lambda r: (r["axis"], r["code"], r["refs"]))
    completed, planned = _ratio(by_id.values())
    per_threat = []
    for threat_id in sorted(THREAT_IDS):
        t_completed, t_planned = _ratio(c for c in by_id.values() if threat_id in c["threat_ids"])
        per_threat.append({"threat_id": threat_id, "completed": t_completed, "planned": t_planned})
    exit_code = EXIT_RISK[risk] + (EXIT_INCOMPLETE if completeness == "INCOMPLETE" else 0)
    return Assessment(
        findings=tuple(findings),
        risk_verdict=risk,
        completeness=completeness,
        reasons=tuple(reasons),
        coverage=None if planned == 0 else {"completed": completed, "planned": planned},
        per_threat_coverage=tuple(per_threat),
        exit_code=exit_code,
        rank=_rank(risk, findings, policy),
    )
