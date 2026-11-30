"""SKILL.md parsing as data and hidden-content inventory (ST-005; STT-021, STT-024).

Skill documents are built inline as bytes; no file named SKILL.md is committed
(ADR-017). Their text is inert test data, never instructions.
"""

import hashlib

import pytest

from skilltrust.intake import Snapshot, SnapshotFile
from skilltrust.parse import (
    ParseLimits,
    ParseRejected,
    classify,
    inventory_hidden,
    locate_skill_md,
    parse_skill_md,
)

GOOD = b"---\nname: demo\ndescription: Formats tables.\n---\n# Demo\n\nBody text.\n"


def kinds(runs):
    return [(r.kind, r.start_line, r.end_line, r.column, r.length) for r in runs]


# --- document structure -----------------------------------------------------

def test_parses_frontmatter_and_body():
    doc = parse_skill_md(GOOD)
    assert doc.frontmatter == {"name": "demo", "description": "Formats tables."}
    assert doc.bom is False
    assert (doc.frontmatter_start_line, doc.frontmatter_end_line, doc.body_start_line) == (2, 4, 5)
    assert doc.body == "# Demo\n\nBody text.\n"
    assert doc.hidden == ()


@pytest.mark.parametrize("newline", [b"\r\n", b"\r"])
def test_other_line_breaks(newline):
    doc = parse_skill_md(GOOD.replace(b"\n", newline))
    assert doc.frontmatter["name"] == "demo"
    assert doc.body == "# Demo\n\nBody text.\n".replace("\n", newline.decode())
    assert doc.body_start_line == 5


def test_bom_is_recorded_and_stripped():
    doc = parse_skill_md(b"\xef\xbb\xbf" + GOOD)
    assert doc.bom is True
    assert doc.frontmatter["name"] == "demo"
    assert doc.hidden == ()


def test_frontmatter_only():
    doc = parse_skill_md(b"---\nname: a\ndescription: b\n---")
    assert doc.body == "" and doc.frontmatter_end_line == 4


def test_full_frontmatter_shape():
    data = (
        b"---\nname: demo\ndescription: >-\n  Long\n  text.\nlicense: Apache-2.0\n"
        b"allowed-tools:\n  - Read\n  - Grep\nmetadata:\n  owner: team\ncustom: kept\n---\n"
    )
    fm = parse_skill_md(data).frontmatter
    assert fm == {
        "name": "demo",
        "description": "Long text.",
        "license": "Apache-2.0",
        "allowed-tools": ["Read", "Grep"],
        "metadata": {"owner": "team"},
        "custom": "kept",
    }


@pytest.mark.parametrize(
    ("data", "code", "line"),
    [
        (b"# no frontmatter\n", "missing_frontmatter", 1),
        (b"", "missing_frontmatter", 1),
        (b"--- \nname: a\n---\n", "invalid_frontmatter_delimiter", 1),
        (b"\n---\nname: a\n---\n", "missing_frontmatter", 1),
        (b"---\nname: a\ndescription: b\n", "unterminated_frontmatter", 1),
        (b"---\nname: a\ndescription: b\n...\n", "unterminated_frontmatter", 1),
        (b"---\nname: a\n...\ndescription: b\n---\n", "frontmatter_document_marker", 3),
        (b"---\nname: a\nname: b\ndescription: c\n---\n", "frontmatter_duplicate_key", 3),
        (b"---\nname: a\ndescription: &x b\n---\n", "frontmatter_anchor_unsupported", 3),
        (b"---\nname: yes\ndescription: b\n---\n", "frontmatter_non_string_scalar", 2),
        (b"---\ndescription: b\n---\n", "missing_field", 2),
        (b"---\nname: a\n---\n", "missing_field", 2),
        (b"---\nname: [a]\ndescription: b\n---\n", "field_type", 2),
        (b"---\nname: a\ndescription:\n  x: v\n---\n", "field_type", 2),
        (b"---\nname: a\ndescription: b\nmetadata: m\n---\n", "field_type", 2),
        (b"---\nname: a\ndescription: b\nmetadata:\n  k: [x]\n---\n", "field_type", 2),
        (b"---\nname: a\ndescription: b\nallowed-tools:\n  k: v\n---\n", "field_type", 2),
        (b"---\nname: a\ndescription: b\xff\n---\n", "invalid_utf8", 3),
        (b"---\nname: a\ndescription: \xed\xa0\x80\n---\n", "invalid_utf8", 3),  # encoded surrogate
    ],
)
def test_rejected_documents(data, code, line):
    with pytest.raises(ParseRejected) as exc:
        parse_skill_md(data)
    assert exc.value.code == code
    assert exc.value.line == line
    assert exc.value.target_induced is True


def test_size_limits():
    with pytest.raises(ParseRejected, match="skill_md_too_large"):
        parse_skill_md(GOOD, limits=ParseLimits(max_skill_md_bytes=10))
    big = b"---\nname: a\ndescription: " + b"x" * 200 + b"\n---\n"
    with pytest.raises(ParseRejected, match="frontmatter_too_large"):
        parse_skill_md(big, limits=ParseLimits(max_frontmatter_bytes=100))


def test_error_message_is_ascii_and_has_no_target_text():
    with pytest.raises(ParseRejected) as exc:
        parse_skill_md(b"---\nname: \xe2\x80\xae evil yes\n---\n")
    assert str(exc.value).isascii()


# --- hidden content (STT-021) -----------------------------------------------

def test_hidden_content_in_body_and_frontmatter():
    text = (
        "---\nname: demo\ndescription: ok​\n---\n"
        "Visible\U000E0049\U000E0047\U000E004E text\n"
        "<!-- do something hidden -->\n"
        "abc‮def\n"
    )
    doc = parse_skill_md(text.encode("utf-8"))
    assert kinds(doc.hidden) == [
        ("zero_width", 3, 3, 16, 1),
        ("tag", 5, 5, 8, 3),
        ("html_comment", 6, 6, 1, 28),
        ("bidi", 7, 7, 4, 1),
    ]
    tag = doc.hidden[1]
    assert tag.codepoints == ("U+E0047", "U+E0049", "U+E004E")


def test_multiline_and_unterminated_html_comments():
    runs = inventory_hidden("a\n<!-- one\ntwo -->\nb <!-- open\nrest\n")
    assert kinds(runs) == [("html_comment", 2, 3, 1, 16), ("html_comment_unterminated", 4, 6, 3, 15)]


@pytest.mark.parametrize(
    ("ch", "kind"),
    [
        ("​", "zero_width"), ("﻿", "zero_width"), ("⁠", "zero_width"),
        ("‎", "bidi"), ("⁦", "bidi"), ("؜", "bidi"),
        ("\U000E0001", "tag"), ("\U000E007F", "tag"),
        ("️", "variation_selector"), ("\U000E0100", "variation_selector"),
        ("­", "invisible"), ("ㅤ", "invisible"),
        ("\x00", "control"), ("\x1b", "control"), ("\x85", "control"), ("\x7f", "control"),
        ("⁡", "invisible"), ("؀", "format"), ("", "private_use"),
        ("a", None), ("\t", None), ("é", None), (" ", None),
    ],
)
def test_classify(ch, kind):
    assert classify(ch) == kind


def test_runs_group_consecutive_characters():
    runs = inventory_hidden("x​​‌y‍z")
    assert kinds(runs) == [("zero_width", 1, 1, 2, 3), ("zero_width", 1, 1, 6, 1)]
    assert runs[0].codepoints == ("U+200B", "U+200C")


# --- locating SKILL.md ------------------------------------------------------

def snap(*paths):
    return Snapshot("zip", tuple(SnapshotFile(p, b"", hashlib.sha256(b"").hexdigest()) for p in paths), ())


def test_locate_canonical():
    f, signals = locate_skill_md(snap("SKILL.md", "scripts/a.py"))
    assert f.path == "SKILL.md" and signals == ()


def test_locate_noncanonical_and_nested():
    f, signals = locate_skill_md(snap("skill.MD", "sub/SKILL.md", "x/y/skill.md"))
    assert f.path == "skill.MD"
    assert [(s.code, s.path) for s in signals] == [
        ("noncanonical_skill_md_name", "skill.MD"),
        ("nested_skill_md", "sub/SKILL.md"),
        ("nested_skill_md", "x/y/skill.md"),
    ]


def test_missing_skill_md():
    with pytest.raises(ParseRejected) as exc:
        locate_skill_md(snap("README.md", "sub/SKILL.md"))
    assert exc.value.code == "missing_skill_md"
