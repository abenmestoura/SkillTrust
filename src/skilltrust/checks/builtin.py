"""Structural checks that always run (ST-006; STT-024; property P9).

They report target-induced intake, manifest and SKILL.md failures as STT-024
evidence, so a crash or rejection can never produce a softer outcome than a
finding. Environment failures (I/O) are not attributed to the target: the
check reports ERROR instead.
"""

from __future__ import annotations

import hashlib
import unicodedata

from ..parse.skill_md import ParseRejected
from .model import (
    STAGE_INTAKE,
    STAGE_MANIFEST,
    STAGE_SKILL_MD,
    CheckContext,
    CheckOutcome,
    CheckSpec,
    StageFailure,
    make_evidence,
    safe_ref,
)

CHECK_INTAKE = "skilltrust.structure.intake"
CHECK_SKILL_MD = "skilltrust.structure.skill_md"
STT_024 = "STT-024"
STRUCTURE_FAMILY = "native-structure"
TARGET_FAILURE_SEVERITY = "high"  # TAXONOMY.md default for STT-024 (>= medium required)


class EnvironmentFailure(RuntimeError):
    """A stage failed for a reason not attributable to the target."""


def _describe(failure: StageFailure) -> str:
    where = f" at {safe_ref(failure.error.path)}" if failure.error.path is not None else ""
    return f"Target-induced {failure.stage} failure: {failure.error.code}{where}."


def _package_evidence(failure: StageFailure) -> dict:
    return make_evidence(
        file_sha256=None,
        path=None,
        span=None,
        rule_id=f"{failure.stage}.{failure.error.code}",
        threat_id=STT_024,
        family=STRUCTURE_FAMILY,
        nature="suspicious_intent",
        severity=TARGET_FAILURE_SEVERITY,
        rationale=_describe(failure),
    )


def _intake(ctx: CheckContext) -> CheckOutcome:
    for stage in (STAGE_INTAKE, STAGE_MANIFEST):
        failure = ctx.failures.get(stage)
        if failure is None:
            continue
        if not failure.target_induced:
            raise EnvironmentFailure(failure.error.code)
        return CheckOutcome("FINDING", _describe(failure), (_package_evidence(failure),))
    return CheckOutcome("PASS", "Package intake and manifest succeeded within limits.")


def _skill_md(ctx: CheckContext) -> CheckOutcome:
    failure = ctx.failures.get(STAGE_SKILL_MD)
    if failure is None:
        return CheckOutcome("PASS", "SKILL.md located and parsed with the strict frontmatter subset.")
    if not failure.target_induced:
        raise EnvironmentFailure(failure.error.code)
    error = failure.error
    if ctx.skill_md_file is None:
        # SKILL.md is missing: a package-level observation.
        return CheckOutcome("FINDING", _describe(failure), (_package_evidence(failure),))
    data = ctx.skill_md_file.data
    line = error.line if isinstance(error, ParseRejected) else None
    evidence = make_evidence(
        file_sha256=hashlib.sha256(data).hexdigest(),
        path=unicodedata.normalize("NFC", ctx.skill_md_file.path),
        span=None if line is None else (line, line),
        rule_id=f"{STAGE_SKILL_MD}.{error.code}",
        threat_id=STT_024,
        family=STRUCTURE_FAMILY,
        nature="suspicious_intent",
        severity=TARGET_FAILURE_SEVERITY,
        rationale=f"SKILL.md could not be parsed unambiguously: {error.code}.",
    )
    return CheckOutcome("FINDING", evidence["rationale"], (evidence,))


BUILTIN_CHECKS = (
    CheckSpec(id=CHECK_INTAKE, threat_ids=(STT_024,), run=_intake),
    CheckSpec(id=CHECK_SKILL_MD, threat_ids=(STT_024,), run=_skill_md, requires=(STAGE_INTAKE, STAGE_MANIFEST)),
)
