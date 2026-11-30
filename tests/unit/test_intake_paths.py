"""Path rules for intake (ST-002; ADR-008; TT-001, TT-005)."""

import json
import re
from pathlib import Path

import pytest

from skilltrust.intake import CollisionIndex, Limits, PathRejected, check_relpath, collision_key

ROOT = Path(__file__).resolve().parents[2]
LIMITS = Limits()

ACCEPTED = [
    "a",
    "notes.md",
    "scripts/run.py",
    "a/b/c/d.txt",
    "caf\u00e9/r\u00e9sum\u00e9.md",
    "CONSOLE.md",  # stem is not a device name
    "con-tips.md",
    "com10.txt",
    ".hidden",
    "a..b",
    "x" * 255,
]

REJECTED = [
    ("", "empty_path"),
    ("/etc/passwd", "absolute_path"),
    ("../up", "dot_component"),
    ("a/../b", "dot_component"),
    ("./a", "dot_component"),
    ("a//b", "empty_component"),
    ("a/", "empty_component"),
    ("a\\b", "backslash"),
    ("\\\\?\\C:\\x", "backslash"),
    ("C:/x", "forbidden_char"),
    ("file.txt:stream", "forbidden_char"),
    ("a?b", "forbidden_char"),
    ("a*b", "forbidden_char"),
    ('a"b', "forbidden_char"),
    ("a<b", "forbidden_char"),
    ("a|b", "forbidden_char"),
    ("name.", "trailing_dot_or_space"),
    ("name ", "trailing_dot_or_space"),
    ("dir./f", "trailing_dot_or_space"),
    ("CON", "reserved_name"),
    ("con.txt", "reserved_name"),
    ("Nul .md", "reserved_name"),
    ("aux.tar.gz", "reserved_name"),
    ("dir/COM1.py", "reserved_name"),
    ("LPT9", "reserved_name"),
    ("com\u00b9.txt", "reserved_name"),
    ("CONOUT$", "reserved_name"),
    ("a\nb", "control_char"),
    ("SKILL.md\n", "control_char"),
    ("a\x00b", "control_char"),
    ("a\x7fb", "control_char"),
    ("a\x85b", "control_char"),
    ("evil\u202egpj.md", "bidi_char"),
    ("a\u2066b", "bidi_char"),
    ("bad\udcff", "not_utf8"),
    ("x" * 1025, "path_too_long"),
    ("\u00e9" * 513, "path_too_long"),  # 1026 UTF-8 bytes
    ("/".join(["d"] * 33), "path_too_deep"),
]


@pytest.mark.parametrize("path", ACCEPTED)
def test_accepted_paths(path):
    check_relpath(path, LIMITS)


@pytest.mark.parametrize(("path", "code"), REJECTED)
def test_rejected_paths(path, code):
    with pytest.raises(PathRejected) as exc:
        check_relpath(path, LIMITS)
    assert exc.value.code == code
    assert exc.value.target_induced is True


def test_limits_are_applied_to_paths():
    small = Limits(max_path_bytes=8, max_depth=2)
    check_relpath("a/b", small)
    with pytest.raises(PathRejected, match="path_too_deep"):
        check_relpath("a/b/c", small)
    with pytest.raises(PathRejected, match="path_too_long"):
        check_relpath("123456789", small)


def _schema_relpath():
    common = json.loads((ROOT / "schemas" / "common.schema.json").read_text(encoding="utf-8"))
    return re.compile(common["$defs"]["relpath"]["pattern"])


# Rules enforced by intake but intentionally not encoded in the schema pattern.
INTAKE_STRICTER_THAN_SCHEMA = {
    "forbidden_char", "trailing_dot_or_space", "reserved_name",
    "not_utf8", "path_too_long", "path_too_deep",
}


def test_accepted_paths_match_schema_relpath():
    pattern = _schema_relpath()
    for path in ACCEPTED:
        assert pattern.search(path), path


def test_schema_rejects_what_intake_rejects_except_documented_gaps():
    pattern = _schema_relpath()
    for path, code in REJECTED:
        if code in INTAKE_STRICTER_THAN_SCHEMA:
            continue
        assert not pattern.search(path), (path, code)


def test_collision_key_folds_case_and_normalization():
    assert collision_key("README.md") == collision_key("readme.MD")
    assert collision_key("caf\u00e9") == collision_key("cafe\u0301")
    assert collision_key("Stra\u00dfe") == collision_key("STRASSE")
    assert collision_key("a") != collision_key("b")


@pytest.mark.parametrize(
    ("paths", "code"),
    [
        ([("a", False), ("a", False)], "duplicate_path"),
        ([("README.md", False), ("readme.md", False)], "path_collision"),
        ([("caf\u00e9.md", False), ("cafe\u0301.md", False)], "path_collision"),
        ([("Docs/a.md", False), ("docs/b.md", False)], "path_collision"),
        ([("a", False), ("a/b", False)], "file_directory_conflict"),
        ([("a/b", False), ("a", False)], "file_directory_conflict"),
        ([("A", True), ("a", False)], "path_collision"),
    ],
)
def test_collision_index_rejects(paths, code):
    index = CollisionIndex()
    with pytest.raises(PathRejected) as exc:
        for path, is_dir in paths:
            index.add(path, is_dir=is_dir)
    assert exc.value.code == code


def test_collision_index_accepts_siblings_and_shared_parents():
    index = CollisionIndex()
    for path, is_dir in [("docs", True), ("docs/a.md", False), ("docs/b.md", False), ("docs/sub", True), ("x", False)]:
        index.add(path, is_dir=is_dir)


def test_error_message_escapes_target_text():
    with pytest.raises(PathRejected) as exc:
        check_relpath("evil\u202egpj.md", LIMITS)
    message = str(exc.value)
    assert "\u202e" not in message
    assert message.isascii()
