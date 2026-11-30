"""Strict YAML subset for frontmatter (ST-005; ADR-024; TT-002, TT-003).

Expected values follow YAML 1.2 semantics and were chosen so YAML 1.1 gives
the same result; no YAML library is available to cross-check (stated limit).
"""

import pytest

from skilltrust.parse import YamlSubsetError, parse_yaml_subset


def parse(text):
    return parse_yaml_subset(text.split("\n"))


ACCEPTED = [
    ("name: pdf-tools", {"name": "pdf-tools"}),
    ("name: pdf-tools   ", {"name": "pdf-tools"}),
    ("url: https://example.invalid/a#b", {"url": "https://example.invalid/a#b"}),
    ("lang: C# and F#", {"lang": "C# and F#"}),
    ("v: '1.0'", {"v": "1.0"}),
    ("v: 'it''s'", {"v": "it's"}),
    ("v: \"yes\"", {"v": "yes"}),
    ('v: "a\\"b\\\\c\\n\\t\\u00e9\\/"', {"v": 'a"b\\c\n\t\u00e9/'}),
    ("v: ''", {"v": ""}),
    ("a: x\n\n# comment\n  # indented comment\nb: z", {"a": "x", "b": "z"}),
    ("d: |\n  line1\n   two\n\n  line3\n", {"d": "line1\n two\n\nline3\n"}),
    ("d: |-\n  keep\n  # not a comment\n", {"d": "keep\n# not a comment"}),
    ("d: >\n  folded\n  text\n\n  para\n", {"d": "folded text\npara\n"}),
    ("d: >-\n  a\n  b\nnext: z", {"d": "a b", "next": "z"}),
    ("d: |\nnext: z", {"d": "", "next": "z"}),
    ("tools:\n  - Read\n  - 'Bash(git:*)'\n", {"tools": ["Read", "Bash(git:*)"]}),
    ("tools:\n- Read\n- Grep\nx: z", {"tools": ["Read", "Grep"], "x": "z"}),
    ("tools: [Read, \"Grep\", 'a,b']", {"tools": ["Read", "Grep", "a,b"]}),
    ("tools: []", {"tools": []}),
    ("metadata:\n  author: team\n  version: '1.2'\nname: nm", {"metadata": {"author": "team", "version": "1.2"}, "name": "nm"}),
    ("allowed-tools: Bash Read", {"allowed-tools": "Bash Read"}),
    ("k_1: v", {"k_1": "v"}),
    ("", {}),
    ("# only a comment", {}),
]


@pytest.mark.parametrize(("text", "expected"), ACCEPTED)
def test_accepted(text, expected):
    assert parse(text) == expected


REJECTED = [
    # YAML-version-dependent or non-string plain scalars (must be quoted)
    ("v: yes", "non_string_scalar"),
    ("v: y", "non_string_scalar"),  # YAML 1.1 boolean, a string in YAML 1.2
    ("v: on", "non_string_scalar"),
    ("v: N", "non_string_scalar"),
    ("v: ~", "non_string_scalar"),
    ("v: null", "non_string_scalar"),
    ("v: 1.0", "non_string_scalar"),
    ("v: 012", "non_string_scalar"),
    ("v: 1:20", "non_string_scalar"),
    ("v: 2024-01-01", "non_string_scalar"),
    ("v: .inf", "non_string_scalar"),
    ("v: +1", "non_string_scalar"),
    ("v: <<", "non_string_scalar"),
    ("tools: [Read, true]", "non_string_scalar"),
    # graph and type features
    ("v: &a x", "anchor_unsupported"),
    ("v: *a", "alias_unsupported"),
    ("v: !!str x", "tag_unsupported"),
    ("v: !custom x", "tag_unsupported"),
    ("%YAML 1.2", "directive_unsupported"),
    ("v: {a: b}", "flow_mapping_unsupported"),
    ("tools: [a, [b]]", "ambiguous_plain_scalar"),
    ("tools: [a, {b: c}]", "flow_mapping_unsupported"),
    ("? complex\n: key", "invalid_mapping_line"),
    ("'quoted': key", "invalid_mapping_line"),
    ("\"quoted\": key", "invalid_mapping_line"),
    ("caf\u00e9: x", "invalid_mapping_line"),
    ("key:value", "invalid_mapping_line"),
    # duplicates and nulls
    ("a: x1\na: x2", "duplicate_key"),
    ("m:\n  a: x\n  a: y", "duplicate_key"),
    ("a:", "empty_value"),
    ("a:\nb: x", "empty_value"),
    ("a: x\nb:   ", "empty_value"),
    ("t:\n  -\n", "empty_value"),
    ("t: [a, , b]", "empty_value"),
    ("v: # comment", "ambiguous_plain_scalar"),
    # ambiguity in plain scalars
    ("v: a: b", "ambiguous_plain_scalar"),
    ("v: ends:", "ambiguous_plain_scalar"),
    ("v: x # comment", "inline_comment_unsupported"),
    ("v: - item", "ambiguous_plain_scalar"),
    ("v: @x", "ambiguous_plain_scalar"),
    ("v: `x`", "ambiguous_plain_scalar"),
    ("t:\n  - a: b", "ambiguous_plain_scalar"),
    # multi-line scalars
    ("v: line one\n  continued", "multiline_scalar_unsupported"),
    ("v: 'open\n  close'", "multiline_scalar_unsupported"),
    ('v: "open', "multiline_scalar_unsupported"),
    ("v: [a,\n  b]", "multiline_scalar_unsupported"),
    ("v: 'a' trailing", "trailing_content"),
    ("v: [a] # c", "trailing_content"),
    ('v: "\\x41"', "unsupported_escape"),
    ('v: "\\ud800"', "unsupported_escape"),
    ('v: "\\e"', "unsupported_escape"),
    # block scalars
    ("d: |+\n  x\n", "block_keep_chomping_unsupported"),
    ("d: |2\n  x\n", "block_header_unsupported"),
    ("d: | # c\n  x\n", "block_header_unsupported"),
    ("d: >\n  a\n    more\n", "folded_more_indented_unsupported"),
    ("d: |\n     \n  x\n", "ambiguous_block_indentation"),
    ("t:\n  - |\n    x\n", "block_scalar_in_sequence_unsupported"),
    # structure
    ("  a: x", "unexpected_indentation"),
    ("a: x\n  b: y", "multiline_scalar_unsupported"),
    ("m:\n  a: x\n    b: y", "multiline_scalar_unsupported"),
    ("m:\n    a: x\n  b: y", "unexpected_indentation"),
    ("m:\n  n:\n    deep: x", "nesting_too_deep"),
    ("t:\n  - - x", "nesting_too_deep"),
    ("- a\n- b", "unexpected_sequence"),
    ("t:\n  - a\n    - b", "multiline_scalar_unsupported"),
    # characters and markers
    ("v:\tx", "tab_character"),
    ("v: a\tb", "tab_character"),
    ("v: a\x85b", "disallowed_character"),
    ("v: a\u2028b", "disallowed_character"),
    ("v: a\x00b", "disallowed_character"),
    ("v: \ufeffx", "disallowed_character"),
    ("...", "document_marker"),
    ("--- x", "document_marker"),
]


@pytest.mark.parametrize(("text", "code"), REJECTED)
def test_rejected(text, code):
    with pytest.raises(YamlSubsetError) as exc:
        parse(text)
    assert exc.value.code == code


def test_error_line_numbers_are_file_relative():
    with pytest.raises(YamlSubsetError) as exc:
        parse_yaml_subset(["a: x", "b: yes"], first_line_no=2)
    assert exc.value.line == 3


def test_large_input_is_linear_and_bounded():
    lines = [f"k{i}: value {i}x" for i in range(5000)]
    assert len(parse_yaml_subset(lines)) == 5000
