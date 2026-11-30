"""Run the pipeline stages and record failures (ST-006).

Stages: intake -> manifest -> SKILL.md. A failed stage yields a StageFailure;
later stages that depend on it do not run. Usage errors (missing input) are
re-raised so the CLI can exit with code 2; programming errors propagate as
internal errors (exit 1). Nothing here interprets target content.
"""

from __future__ import annotations

import unicodedata
from typing import Callable

from ..intake.model import IntakeError, IntakeUsageError, Snapshot
from ..manifest import build_manifest
from ..parse.skill_md import locate_skill_md, parse_skill_md
from .model import STAGE_INTAKE, STAGE_MANIFEST, STAGE_SKILL_MD, CheckContext, StageFailure


def prepare_context(load: Callable[[], Snapshot]) -> CheckContext:
    failures: dict[str, StageFailure] = {}
    try:
        snapshot = load()
    except IntakeUsageError:
        raise
    except IntakeError as exc:
        failures[STAGE_INTAKE] = StageFailure(STAGE_INTAKE, exc)
        return CheckContext(failures=failures)

    signals = list(snapshot.signals)
    try:
        manifest = build_manifest(snapshot)
    except IntakeError as exc:
        failures[STAGE_MANIFEST] = StageFailure(STAGE_MANIFEST, exc)
        return CheckContext(snapshot=snapshot, signals=tuple(signals), failures=failures)

    skill_file = None
    document = None
    try:
        skill_file, located = locate_skill_md(snapshot)
        signals.extend(located)
        document = parse_skill_md(skill_file.data, unicodedata.normalize("NFC", skill_file.path))
    except IntakeError as exc:
        failures[STAGE_SKILL_MD] = StageFailure(STAGE_SKILL_MD, exc)

    signals.sort(key=lambda s: (s.path, s.code))
    return CheckContext(
        snapshot=snapshot,
        manifest=manifest,
        skill_md_file=skill_file,
        skill_md=document,
        signals=tuple(signals),
        failures=failures,
    )
