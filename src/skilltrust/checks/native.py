"""Native static rule checks, one per threat category (ST-007; RULES.md).

Each check runs the shipped rules of its category over the immutable snapshot
and requires the SKILL.md stage, so a structural failure makes it ERROR
(ST-006). Static rules emit `suspected` evidence only.
"""

from __future__ import annotations

from ..rules.engine import CATEGORIES, get_ruleset, run_category
from .model import STAGE_SKILL_MD, CheckContext, CheckOutcome, CheckSpec


def native_check_id(threat_id: str) -> str:
    return "skilltrust.native." + threat_id.lower().replace("-", "")


def _make(threat_id: str) -> CheckSpec:
    def run(ctx: CheckContext) -> CheckOutcome:
        result = run_category(ctx, threat_id)
        note = f" {result.dropped} further match(es) dropped by per-file limits." if result.dropped else ""
        if not result.evidence:
            return CheckOutcome("PASS", f"{result.rule_count} native rule(s) evaluated; nothing observed.{note}")
        return CheckOutcome(
            "FINDING",
            f"{len(result.evidence)} observation(s) from {result.rule_count} native rule(s).{note}",
            result.evidence,
        )

    return CheckSpec(id=native_check_id(threat_id), threat_ids=(threat_id,), run=run, requires=(STAGE_SKILL_MD,))


get_ruleset()  # an invalid or tampered ruleset fails here, before any scan (ADR-029)
NATIVE_CHECKS = tuple(_make(t) for t in CATEGORIES)
NATIVE_CHECK_IDS = tuple(spec.id for spec in NATIVE_CHECKS)
