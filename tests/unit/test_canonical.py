"""RFC 8785 (JCS) canonicalization profile (ST-004; ADR-011)."""

import json

import pytest

from skilltrust.canonical import MAX_SAFE_INTEGER, CanonicalizationError, canonicalize


def test_rfc8785_property_sorting_uses_utf16_code_units():
    # RFC 8785 section 3.2.3 example. Code-point order would put U+1F600 after
    # U+FB33; UTF-16 order puts its surrogate pair (0xD83D...) first.
    value = {
        "€": "Euro Sign",
        "\r": "Carriage Return",
        "דּ": "Hebrew Letter Dalet With Dagesh",
        "1": "One",
        "\U0001f600": "Emoji: Grinning Face",
        "\u0080": "Control",
        "ö": "Latin Small Letter O With Diaeresis",
    }
    keys = list(json.loads(canonicalize(value).decode("utf-8")))
    assert keys == ["\r", "1", "\u0080", "ö", "€", "\U0001f600", "דּ"]


def test_exact_bytes_for_a_nested_object():
    value = {"b": [1, True, None, "x"], "a": {"d": -5, "c": False}, "": ""}
    assert canonicalize(value) == b'{"":"","a":{"c":false,"d":-5},"b":[1,true,null,"x"]}'


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('"', '"\\""'),
        ("\\", '"\\\\"'),
        ("/", '"/"'),
        ("\b\f\n\r\t", '"\\b\\f\\n\\r\\t"'),
        ("\x00\x0f\x1f", '"\\u0000\\u000f\\u001f"'),
        ("\x7f\u0080  ", '"\x7f\u0080  "'),
        ("café € \U0001f600", '"café € \U0001f600"'),
    ],
)
def test_string_escaping(text, expected):
    assert canonicalize(text) == expected.encode("utf-8")


def test_output_is_utf8_not_ascii_escaped():
    assert canonicalize("é") == b'"\xc3\xa9"'


def test_integer_bounds():
    assert canonicalize(MAX_SAFE_INTEGER) == str(MAX_SAFE_INTEGER).encode()
    assert canonicalize(-MAX_SAFE_INTEGER) == str(-MAX_SAFE_INTEGER).encode()
    assert canonicalize(0) == b"0"
    for bad in (MAX_SAFE_INTEGER + 1, -MAX_SAFE_INTEGER - 1):
        with pytest.raises(CanonicalizationError):
            canonicalize(bad)


@pytest.mark.parametrize("bad", [1.0, 0.5, float("nan"), {"a": [1.5]}, {1: "x"}, b"bytes", {"x": object()}, "\udc80"])
def test_rejected_values(bad):
    with pytest.raises(CanonicalizationError):
        canonicalize(bad)


def test_tuple_is_an_array():
    assert canonicalize((1, 2)) == b"[1,2]"


def test_agrees_with_json_for_ascii_documents():
    value = {"z": [3, 2, 1], "manifest_schema": "0.2", "entries": [{"path": "a/b.md", "size_bytes": 7}]}
    expected = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert canonicalize(value) == expected


def test_nesting_limit():
    deep = []
    for _ in range(70):
        deep = [deep]
    with pytest.raises(CanonicalizationError):
        canonicalize(deep)
