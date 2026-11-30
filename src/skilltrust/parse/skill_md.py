"""Parse SKILL.md as untrusted data (ST-005; STT-021, STT-024; TT-002, TT-003).

SKILL.md content is never interpreted as instructions. This module only
locates the file, decodes it strictly, splits the frontmatter from the body,
parses the frontmatter with the strict YAML subset (ADR-024), checks the shape
of known fields and inventories hidden content.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from ..intake.model import IntakeError, Signal, Snapshot, SnapshotFile
from .hidden import HiddenRun, inventory_hidden
from .yaml_subset import YamlSubsetError, parse_yaml_subset

CANONICAL_NAME = "SKILL.md"
_BOM = b"\xef\xbb\xbf"
_LINE_BREAK = re.compile(r"\r\n|\r|\n")
_STRING_FIELDS = ("name", "description", "license", "compatibility")
_REQUIRED_FIELDS = ("name", "description")


class ParseRejected(IntakeError):
    """SKILL.md could not be parsed unambiguously (target-induced: STT-024)."""

    target_induced = True

    def __init__(self, code: str, path: str | None = None, line: int | None = None, detail: str = "") -> None:
        self.line = line
        where = f"line {line}" if line is not None else ""
        super().__init__(code, path, "; ".join(x for x in (where, detail) if x))


@dataclass(frozen=True, slots=True)
class ParseLimits:
    """Parser bounds (not policy-configurable in M1)."""

    max_skill_md_bytes: int = 1024 * 1024
    max_frontmatter_bytes: int = 64 * 1024


@dataclass(frozen=True, slots=True)
class SkillDocument:
    path: str
    bom: bool
    frontmatter: dict[str, Any]
    frontmatter_start_line: int  # first line after the opening '---'
    frontmatter_end_line: int  # the closing '---' line
    body: str  # raw text after the closing delimiter line, line breaks preserved
    body_start_line: int
    hidden: tuple[HiddenRun, ...]  # whole file, BOM excluded


def locate_skill_md(snapshot: Snapshot) -> tuple[SnapshotFile, tuple[Signal, ...]]:
    """Return the root SKILL.md and related signals, or raise ParseRejected."""
    root = [f for f in snapshot.files if "/" not in f.path and f.path.casefold() == "skill.md"]
    if not root:
        raise ParseRejected("missing_skill_md")
    (skill,) = root  # intake rejects case collisions, so there is at most one
    signals = []
    if skill.path != CANONICAL_NAME:
        signals.append(Signal("noncanonical_skill_md_name", skill.path))
    for f in snapshot.files:
        if "/" in f.path and f.path.rsplit("/", 1)[1].casefold() == "skill.md":
            signals.append(Signal("nested_skill_md", f.path))
    return skill, tuple(signals)


def _check_fields(fm: dict[str, Any], path: str, line: int) -> None:
    for key in _REQUIRED_FIELDS:
        if key not in fm:
            raise ParseRejected("missing_field", path, line, key)
    for key in _STRING_FIELDS:
        if key in fm and not isinstance(fm[key], str):
            raise ParseRejected("field_type", path, line, key)
    if "allowed-tools" in fm:
        value = fm["allowed-tools"]
        if not (isinstance(value, str) or (isinstance(value, list) and all(isinstance(v, str) for v in value))):
            raise ParseRejected("field_type", path, line, "allowed-tools")
    if "metadata" in fm:
        value = fm["metadata"]
        if not (isinstance(value, dict) and all(isinstance(v, str) for v in value.values())):
            raise ParseRejected("field_type", path, line, "metadata")


def parse_skill_md(data: bytes, path: str = CANONICAL_NAME, limits: ParseLimits | None = None) -> SkillDocument:
    limits = limits or ParseLimits()
    if len(data) > limits.max_skill_md_bytes:
        raise ParseRejected("skill_md_too_large", path)
    bom = data.startswith(_BOM)
    raw = data[len(_BOM):] if bom else data
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        line = raw.count(b"\n", 0, exc.start) + 1
        raise ParseRejected("invalid_utf8", path, line) from None

    hidden = inventory_hidden(text)
    breaks = list(_LINE_BREAK.finditer(text))
    lines = _LINE_BREAK.split(text)
    if not lines or lines[0] != "---":
        code = "invalid_frontmatter_delimiter" if lines and lines[0].rstrip() == "---" else "missing_frontmatter"
        raise ParseRejected(code, path, 1)
    close = next((k for k in range(1, len(lines)) if lines[k] == "---"), None)
    if close is None:
        raise ParseRejected("unterminated_frontmatter", path, 1)
    fm_lines = lines[1:close]
    if sum(len(x.encode("utf-8")) + 1 for x in fm_lines) > limits.max_frontmatter_bytes:
        raise ParseRejected("frontmatter_too_large", path, 2)
    try:
        frontmatter = parse_yaml_subset(fm_lines, first_line_no=2)
    except YamlSubsetError as exc:
        raise ParseRejected(f"frontmatter_{exc.code}", path, exc.line) from None
    _check_fields(frontmatter, path, 2)

    # Body starts after the line break that ends the closing delimiter line.
    body_offset = breaks[close].end() if close < len(breaks) else len(text)
    return SkillDocument(
        path=path,
        bom=bom,
        frontmatter=frontmatter,
        frontmatter_start_line=2,
        frontmatter_end_line=close + 1,
        body=text[body_offset:],
        body_start_line=close + 2,
        hidden=hidden,
    )
