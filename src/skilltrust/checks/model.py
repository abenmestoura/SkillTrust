"""Check model (ST-006; ALGORITHM.md sections 3 and 5)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Literal

from .. import __version__
from ..evidence.ids import evidence_id
from ..intake.model import IntakeError, Signal, Snapshot, SnapshotFile
from ..parse.skill_md import SkillDocument

NATIVE_SOURCE = {"kind": "native", "name": "skilltrust", "version": __version__}

# Pipeline stages a check may depend on.
STAGE_INTAKE = "intake"
STAGE_MANIFEST = "manifest"
STAGE_SKILL_MD = "skill_md"
STAGES = (STAGE_INTAKE, STAGE_MANIFEST, STAGE_SKILL_MD)


@dataclass(frozen=True, slots=True)
class StageFailure:
    stage: str
    error: IntakeError

    @property
    def target_induced(self) -> bool:
        return self.error.target_induced


@dataclass(frozen=True, slots=True)
class CheckContext:
    """Everything a check may read. Stages that failed have a StageFailure and
    their outputs are None; checks never see a partial result."""

    snapshot: Snapshot | None = None
    manifest: dict[str, Any] | None = None
    skill_md_file: SnapshotFile | None = None
    skill_md: SkillDocument | None = None
    signals: tuple[Signal, ...] = ()
    failures: dict[str, StageFailure] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class CheckOutcome:
    """What a check executor returns. Only PASS and FINDING are allowed:
    NOT_APPLICABLE and SKIPPED are decided by the planner, ERROR by failure."""

    status: Literal["PASS", "FINDING"]
    reason: str
    evidence: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True, slots=True)
class NaRule:
    """A planner rule that makes a check NOT_APPLICABLE (never the target's choice)."""

    id: str
    applies: Callable[[CheckContext], bool]


@dataclass(frozen=True, slots=True)
class CheckSpec:
    id: str
    threat_ids: tuple[str, ...]
    run: Callable[[CheckContext], CheckOutcome]
    requires: tuple[str, ...] = ()
    na_rules: tuple[NaRule, ...] = ()
    # Source that executes the check (kind, name, version) as sorted pairs, so the
    # spec stays hashable; None means the native engine (NATIVE_SOURCE).
    executor: tuple[tuple[str, str], ...] | None = None


class CheckIncomplete(RuntimeError):
    """A check stopped before covering its whole input (a bound was reached).
    The planner reports it as ERROR, so coverage becomes INCOMPLETE."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class PolicyError(ValueError):
    """The policy cannot be used with this tool version (usage error, exit 2)."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        super().__init__(f"{code}: {detail}" if detail else code)


def safe_ref(text: str, limit: int = 200) -> str:
    """Escape target-derived text for tool-authored fields (TT-008)."""
    escaped = ascii(text)
    return escaped if len(escaped) <= limit else escaped[: limit - 3] + "..."


def make_evidence(
    *,
    file_sha256: str | None,
    path: str | None,
    span: tuple[int, int] | None,
    rule_id: str,
    threat_id: str,
    family: str,
    nature: str,
    severity: str,
    rationale: str,
    rule_digest: str | None = None,
) -> dict[str, Any]:
    """Build schema-shaped native evidence with a deterministic id.

    Static native rules emit `suspected` only (ALGORITHM.md section 3).
    """
    evidence: dict[str, Any] = {
        "file_sha256": file_sha256,
        "path": path,
        "span": None if span is None else {"start_line": span[0], "end_line": span[1]},
        "source": {**NATIVE_SOURCE, "rule_id": rule_id, "rule_digest": rule_digest},
        "threat_id": threat_id,
        "family": family,
        "nature": nature,
        "severity": severity,
        "status": "suspected",
        "rationale": rationale,
    }
    evidence["id"] = evidence_id(evidence)
    return evidence
