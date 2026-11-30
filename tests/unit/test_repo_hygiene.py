"""ADR-017 / TT-014: fixtures must never be auto-loaded as real skills by coding agents."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA_DIRS = ["tests", "benchmark", "examples", "rules"]
AGENT_DIRS = {".claude", ".agents", ".codex", ".cursor", ".windsurf", ".gemini", "skills"}


def _files(directory: str):
    base = ROOT / directory
    if not base.exists():
        return []
    return [p for p in base.rglob("*") if p.is_file()]


def test_no_canonical_skill_file_in_data_dirs():
    offenders = [
        p.relative_to(ROOT).as_posix()
        for d in DATA_DIRS
        for p in _files(d)
        if p.name.casefold() == "skill.md"
    ]
    assert not offenders, f"rename to *.fixture: {offenders}"


def test_no_agent_discovery_directories_in_data_dirs():
    offenders = [
        p.relative_to(ROOT).as_posix()
        for d in DATA_DIRS
        for p in _files(d)
        if AGENT_DIRS & {part.casefold() for part in p.relative_to(ROOT).parts[1:-1]}
    ]
    assert not offenders, offenders


def test_fixture_files_use_fixture_suffix():
    allowed = {".gitkeep", "README.md"}
    offenders = [
        p.relative_to(ROOT).as_posix()
        for p in _files("tests/fixtures")
        if p.name not in allowed and not p.name.endswith(".fixture")
    ]
    assert not offenders, offenders


def test_gitattributes_disables_eol_conversion():
    lines = (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()
    assert "* -text" in lines
