"""Deduplication of evidence into findings (ST-009; ALGORITHM.md section 2).

Input is normalized evidence (ST-008). The output depends only on the set of
evidence ids and their content, never on input order (P1, P2).
"""

from __future__ import annotations

import hashlib
from typing import Any, Iterable

from ..canonical import canonicalize
from .policy import SEVERITY_RANK, Policy, is_identifier

NATURE_RANK = {"anomaly": 1, "capability": 2, "suspicious_intent": 3, "violation": 4}


class SteaError(ValueError):
    """The input cannot be aggregated (an internal error: inputs are normalized upstream)."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def rule_class(ev: dict[str, Any], policy: Policy) -> str:
    source = ev["source"]
    native = f"{source['name']}:{source['rule_id']}"
    mapped = policy.rule_classes.get(native, native)
    if not is_identifier(mapped):
        raise SteaError("rule_class_not_identifier")
    return mapped


def finding_key(ev: dict[str, Any], policy: Policy) -> dict[str, Any]:
    span = ev["span"]
    return {
        "file_sha256": ev["file_sha256"],
        "threat_id": ev["threat_id"],
        "rule_class": rule_class(ev, policy),
        "span": None if span is None else {"start_line": span["start_line"], "end_line": span["end_line"]},
    }


def finding_id(key: dict[str, Any]) -> str:
    return "fd:" + hashlib.sha256(canonicalize(key)).hexdigest()


def _max_severity(group: list[dict[str, Any]]) -> str:
    return max((e["severity"] for e in group), key=SEVERITY_RANK.__getitem__)


def _aggregate(fid: str, key: dict[str, Any], group: list[dict[str, Any]]) -> dict[str, Any]:
    live = [e for e in group if e["status"] != "refuted"]
    if any(e["status"] == "confirmed" for e in group):
        status = "confirmed"
    elif not live:
        status = "refuted"
    else:
        status = "suspected"
    paths = {e["path"] for e in group if e["path"] is not None}
    return {
        "id": fid,
        "key": key,
        # Identical files share a sha256; the smallest path names the finding.
        "path": min(paths, key=lambda p: p.encode("utf-8")) if paths else None,
        "severity": _max_severity(live or group),
        "status": status,
        "conflict": bool(live) and len(live) != len(group),
        "nature": max((e["nature"] for e in group), key=NATURE_RANK.__getitem__),
        "families": sorted({e["family"] for e in live}),
        "evidence_ids": sorted(e["id"] for e in group),
    }


def correlate(evidence: Iterable[dict[str, Any]], policy: Policy) -> list[dict[str, Any]]:
    """Return findings sorted by id. Repeated evidence ids count once."""
    unique: dict[str, dict[str, Any]] = {}
    for ev in evidence:
        unique.setdefault(ev["id"], ev)
    groups: dict[str, tuple[dict[str, Any], list[dict[str, Any]]]] = {}
    for ev in unique.values():
        key = finding_key(ev, policy)
        groups.setdefault(finding_id(key), (key, []))[1].append(ev)
    return [_aggregate(fid, key, group) for fid, (key, group) in sorted(groups.items())]
