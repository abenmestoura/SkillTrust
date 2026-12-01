"""Descriptive comparison of evidence sources across SkillTrust reports (ST-011c; ROADMAP M3).

Pure functions: reports in, a JSON-ready table out. The comparison unit is
(package x threat category), as in BENCHMARK.md (ADR-019); a secondary view
uses (package x file x threat). A source "fires" on a unit when it produced
at least one non-refuted piece of evidence of at least `min_severity`.

This is agreement between tools, not accuracy: there are no labels here, so
nothing in the output is a precision, recall or superiority claim (M4 needs a
frozen, independently labeled dataset). A package whose check for a source
did not complete (ERROR, SKIPPED, missing) is excluded from every comparison
involving that source and listed separately, never counted as "no finding".
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from itertools import combinations
from typing import Any

from .stea.policy import SEVERITY_RANK

NATIVE = "native"
# Source name -> the check ids whose completion makes the source's silence meaningful.
ADAPTER_CHECKS = {"gitleaks": "skilltrust.adapter.gitleaks", "cisco-skill-scanner": "skilltrust.adapter.skill_scanner"}
COMPLETED = frozenset({"PASS", "FINDING"})


def source_of(ev: Mapping[str, Any]) -> str:
    src = ev["source"]
    return NATIVE if src["kind"] == "native" else src["name"]


def _kept(ev: Mapping[str, Any], min_rank: int) -> bool:
    return ev["status"] != "refuted" and SEVERITY_RANK[ev["severity"]] >= min_rank


def fired(report: Mapping[str, Any], min_severity: str = "informative", *, by_file: bool = False) -> dict[str, set]:
    """Units each source fired on: threat ids, or (path, threat) pairs with by_file."""
    min_rank = SEVERITY_RANK[min_severity]
    out: dict[str, set] = {}
    for ev in report["evidence"]:
        if _kept(ev, min_rank):
            unit = (ev["path"], ev["threat_id"]) if by_file else ev["threat_id"]
            out.setdefault(source_of(ev), set()).add(unit)
    return out


def completed(report: Mapping[str, Any], source: str) -> bool:
    """True when the source ran to completion on this package (native: intake succeeded)."""
    checks = {c["id"]: c["status"] for c in report["checks"]}
    if source == NATIVE:
        return checks.get("skilltrust.structure.intake") in COMPLETED
    return checks.get(ADAPTER_CHECKS[source]) in COMPLETED


def compare(reports: Sequence[tuple[str, Mapping[str, Any]]], sources: Sequence[str], *,
            min_severity: str = "informative", by_file: bool = False) -> dict[str, Any]:
    """Agreement table between `sources` over labeled reports (deterministic, integers only)."""
    unknown = [s for s in sources if s != NATIVE and s not in ADAPTER_CHECKS]
    if unknown or len(set(sources)) != len(sources) or min_severity not in SEVERITY_RANK:
        raise ValueError("bad sources or severity")
    sources = sorted(sources)
    labels = [label for label, _ in reports]
    if len(set(labels)) != len(labels):
        raise ValueError("duplicate package label")
    per_package = []
    failures: dict[str, list[str]] = {s: [] for s in sources}
    for label, report in sorted(reports, key=lambda r: r[0]):
        ok = {s: completed(report, s) for s in sources}
        for s in sources:
            if not ok[s]:
                failures[s].append(label)
        units = fired(report, min_severity, by_file=by_file)
        per_package.append((label, ok, {s: {(label, u) for u in units.get(s, set())} for s in sources}))

    per_source = {}
    for s in sources:
        done = [u[s] for _, ok, u in per_package if ok[s]]
        per_source[s] = {"packages_completed": len(done), "packages_fired": sum(1 for x in done if x),
                         "units": sum(len(x) for x in done)}

    pairwise = []
    for a, b in combinations(sources, 2):
        common = [(label, u) for label, ok, u in per_package if ok[a] and ok[b]]
        ua = set().union(*(u[a] for _, u in common)) if common else set()
        ub = set().union(*(u[b] for _, u in common)) if common else set()
        pairwise.append({"a": a, "b": b, "packages": len(common), "both": len(ua & ub), "only_a": len(ua - ub),
                         "only_b": len(ub - ua), "union": len(ua | ub)})

    threats: dict[str, dict[str, int]] = {}
    for label, ok, u in per_package:
        for s in sources:
            if not ok[s]:
                continue
            for _, unit in u[s]:
                threat = unit[1] if by_file else unit
                threats.setdefault(threat, {x: 0 for x in sources})[s] += 1
    return {
        "unit": "package x file x threat" if by_file else "package x threat",
        "min_severity": min_severity,
        "packages": len(per_package),
        "sources": sources,
        "per_source": per_source,
        "pairwise": pairwise,
        "per_threat": {t: threats[t] for t in sorted(threats)},
        "failures": {s: failures[s] for s in sources},
    }


def render_markdown(table: Mapping[str, Any]) -> str:
    """Plain Markdown tables for one comparison (no derived ratios, raw counts only)."""
    s = table["sources"]
    lines = [f"Unit: {table['unit']}; evidence of severity >= {table['min_severity']}; "
             f"{table['packages']} packages.", "",
             "| Source | Packages completed | Packages with a finding | Units |", "|---|---|---|---|"]
    for name in s:
        p = table["per_source"][name]
        lines.append(f"| {name} | {p['packages_completed']} | {p['packages_fired']} | {p['units']} |")
    lines += ["", "| A | B | Packages (both completed) | Both | Only A | Only B | Union |", "|---|---|---|---|---|---|---|"]
    for p in table["pairwise"]:
        lines.append(f"| {p['a']} | {p['b']} | {p['packages']} | {p['both']} | {p['only_a']} | {p['only_b']} | {p['union']} |")
    lines += ["", "| Threat | " + " | ".join(s) + " |", "|---|" + "---|" * len(s)]
    for threat, counts in table["per_threat"].items():
        lines.append(f"| {threat} | " + " | ".join(str(counts[x]) for x in s) + " |")
    failed = {k: v for k, v in table["failures"].items() if v}
    lines += ["", "Incomplete runs (excluded for that source): "
              + ("; ".join(f"{k}: {', '.join(v)}" for k, v in failed.items()) if failed else "none") + "."]
    return "\n".join(lines) + "\n"
