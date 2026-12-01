"""Check planner and explicit failure states (ST-006; ALGORITHM.md sections 3 and 5).

Every check in the catalog produces exactly one result. Rules:

* the structural checks (builtin.py) always run, whatever the catalog, so a
  target-induced failure always yields STT-024 evidence (P9);
* a check whose required stage failed is ERROR, never skipped or passed;
* NOT_APPLICABLE is decided only here, by an explicit planner rule (na_rule);
* SKIPPED is used only when the caller's time budget is exhausted, and never
  for the structural checks; required checks run before optional ones, so an
  optional adapter cannot use up the budget of a required check (ST-011d);
* an executor that raises, returns another status, or returns inconsistent
  evidence is ERROR (fail closed);
* a policy that requires a check unknown to this tool version is rejected
  before anything runs (PolicyError, usage error, ADR-016).

Results are sorted by check id and evidence by id, so the output does not
depend on catalog order (P1).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable

from ..evidence import EvidenceError, EvidenceOptions, Normalizer
from .builtin import BUILTIN_CHECKS, EnvironmentFailure
from .model import NATIVE_SOURCE, STAGES, CheckContext, CheckIncomplete, CheckOutcome, CheckSpec, PolicyError


@dataclass(frozen=True, slots=True)
class PlanResult:
    checks: tuple[dict[str, Any], ...]
    evidence: tuple[dict[str, Any], ...]


def full_catalog(extra: Iterable[CheckSpec] = ()) -> tuple[CheckSpec, ...]:
    # Imported here so that loading the rules package never imports the planner
    # first; an invalid shipped ruleset fails before any check runs (ADR-029).
    from .native import NATIVE_CHECKS

    catalog = tuple(BUILTIN_CHECKS) + tuple(NATIVE_CHECKS) + tuple(extra)
    ids = [spec.id for spec in catalog]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate check id in catalog")
    for spec in catalog:
        if not spec.threat_ids:
            raise ValueError(f"check {spec.id} covers no threat")
        unknown = set(spec.requires) - set(STAGES)
        if unknown:
            raise ValueError(f"check {spec.id} requires unknown stage")
    return catalog


def validate_required(catalog: tuple[CheckSpec, ...], required_checks: Iterable[str]) -> frozenset[str]:
    required = frozenset(required_checks)
    if not required:
        raise PolicyError("no_required_checks")  # P6: an empty scan is never COMPLETE
    known = {spec.id for spec in catalog}
    unknown = sorted(required - known)
    if unknown:
        raise PolicyError("unknown_required_check", ", ".join(ascii(u) for u in unknown))
    return required


def _result(spec: CheckSpec, required: frozenset[str], status: str, reason: str, na_rule: str | None = None) -> dict:
    result: dict[str, Any] = {
        "id": spec.id,
        "required": spec.id in required,
        "status": status,
        "reason": reason,
        "threat_ids": sorted(spec.threat_ids),
        "executor": dict(NATIVE_SOURCE) if spec.executor is None else dict(spec.executor),
    }
    if na_rule is not None:
        result["na_rule"] = na_rule
    return result


def _validate_outcome(spec: CheckSpec, outcome: object) -> str | None:
    """Return an error reason, or None if the outcome is consistent."""
    if not isinstance(outcome, CheckOutcome):
        return "Check returned no valid outcome."
    if outcome.status not in ("PASS", "FINDING"):
        return "Check returned a status reserved to the planner."
    if outcome.status == "FINDING" and not outcome.evidence:
        return "Check reported FINDING without evidence."
    if outcome.status == "PASS" and outcome.evidence:
        return "Check reported PASS with evidence."
    for ev in outcome.evidence:
        if not isinstance(ev, dict) or ev.get("threat_id") not in spec.threat_ids:
            return "Check produced evidence outside its declared threats."
    if not isinstance(outcome.reason, str) or not outcome.reason:
        return "Check returned an empty reason."
    return None


def run_checks(
    ctx: CheckContext,
    required_checks: Iterable[str],
    extra_checks: Iterable[CheckSpec] = (),
    *,
    budget_exhausted: Callable[[], bool] = lambda: False,
    evidence_options: EvidenceOptions | None = None,
) -> PlanResult:
    catalog = full_catalog(extra_checks)
    required = validate_required(catalog, required_checks)
    normalizer = Normalizer(ctx, evidence_options)

    # A stage that did not run because an earlier one failed is unavailable too:
    # a dependent check must never run on missing input.
    first_failed = min((STAGES.index(s) for s in ctx.failures), default=len(STAGES))
    unavailable = set(STAGES[first_failed:])

    results: list[dict[str, Any]] = []
    evidence: dict[str, dict[str, Any]] = {}
    # Required checks run first, so a slow optional check (an adapter) cannot
    # exhaust the time budget before them (ST-011d). Results are sorted below.
    for spec in sorted(catalog, key=lambda s: (s.id not in required, s.id)):
        failed = [stage for stage in spec.requires if stage in unavailable]
        if failed:
            results.append(_result(spec, required, "ERROR", f"Required stage unavailable: {', '.join(failed)}."))
            continue
        # Structural checks are cheap and carry P9: they are never skipped.
        if spec not in BUILTIN_CHECKS and budget_exhausted():
            results.append(_result(spec, required, "SKIPPED", "Scan time budget exhausted before this check."))
            continue
        try:
            na = next((rule for rule in spec.na_rules if rule.applies(ctx)), None)
        except Exception as exc:  # fail closed: a broken planner rule is an error
            results.append(_result(spec, required, "ERROR", f"Applicability rule failed: {type(exc).__name__}."))
            continue
        if na is not None:
            results.append(_result(spec, required, "NOT_APPLICABLE", f"Planner rule {na.id} applies.", na.id))
            continue
        try:
            outcome = spec.run(ctx)
        except EnvironmentFailure as exc:
            results.append(_result(spec, required, "ERROR", f"Environment failure: {exc}."))
            continue
        except CheckIncomplete as exc:
            results.append(_result(spec, required, "ERROR", f"Analysis incomplete: {exc.code}."))
            continue
        except Exception as exc:  # fail closed (ARCHITECTURE: missing results are errors)
            results.append(_result(spec, required, "ERROR", f"Check raised {type(exc).__name__}."))
            continue
        problem = _validate_outcome(spec, outcome)
        if problem is not None:
            results.append(_result(spec, required, "ERROR", problem))
            continue
        try:
            normalized = [normalizer.normalize(ev) for ev in outcome.evidence]
        except EvidenceError as exc:  # fail closed (ST-008)
            results.append(_result(spec, required, "ERROR", f"Check produced invalid evidence: {exc.code}."))
            continue
        results.append(_result(spec, required, outcome.status, outcome.reason))
        for ev in normalized:
            evidence[ev["id"]] = ev  # duplicate ids are idempotent (P2)

    return PlanResult(
        checks=tuple(sorted(results, key=lambda r: r["id"])),
        evidence=tuple(evidence[k] for k in sorted(evidence)),
    )
