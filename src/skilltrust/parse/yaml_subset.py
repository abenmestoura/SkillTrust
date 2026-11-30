"""Strict YAML subset for SKILL.md frontmatter (ST-005, ADR-024; TT-002, TT-003).

No YAML library is used. The parser accepts a deliberately small subset whose
meaning is the same under YAML 1.1 and 1.2 and in every conforming parser, and
rejects everything else. Accepted:

* a block mapping with keys matching ``[A-Za-z][A-Za-z0-9_-]*`` (no duplicates);
* values that are strings, one nested block mapping level, or sequences of
  strings (block ``- item`` lines or a single-line ``[a, "b"]`` flow sequence);
* string forms: plain (single line), single-quoted, double-quoted (a small
  escape set), literal ``|`` / folded ``>`` block scalars with clip or strip
  chomping;
* blank lines and full-line ``#`` comments.

Rejected (each with a stable code): anchors, aliases, tags, directives,
document markers, flow mappings, complex or quoted keys, empty (null) values,
multi-line plain or quoted scalars, inline comments, tabs, YAML-version-
dependent line breaks (U+0085, U+2028, U+2029), control characters, and plain
scalars that any YAML version could resolve to a non-string (booleans such as
``yes``/``on``, nulls, numbers, dates, ``<<``): such values must be quoted.
"""

from __future__ import annotations

import re
from typing import Any

MAX_DEPTH = 2  # top-level mapping plus one nested mapping

_KEY = re.compile(r"([A-Za-z][A-Za-z0-9_-]*):(?: |$)")
_BLOCK_HEADER = re.compile(r"[|>][-]?")
_DOC_MARKER = re.compile(r"(?:---|\.\.\.)(?: |$)")
# YAML 1.1 booleans/nulls (a superset of YAML 1.2 core).
_NON_STRING_WORDS = frozenset(
    "y Y yes Yes YES n N no No NO true True TRUE false False FALSE on On ON off Off OFF "
    "~ null Null NULL".split()
)
_NON_STRING_START = frozenset("0123456789+-.")  # numbers, dates, sexagesimal, .inf/.nan
_INDICATOR_CODES = {
    "&": "anchor_unsupported",
    "*": "alias_unsupported",
    "!": "tag_unsupported",
    "%": "directive_unsupported",
    "{": "flow_mapping_unsupported",
}
_PLAIN_FORBIDDEN_START = frozenset("-?:,[]{}#&*!|>'\"%@`")
_DOUBLE_ESCAPES = {"\\": "\\", '"': '"', "/": "/", "n": "\n", "t": "\t", "r": "\r"}
_DISALLOWED = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f  ﻿\t]")


class YamlSubsetError(ValueError):
    def __init__(self, code: str, line: int) -> None:
        self.code = code
        self.line = line  # 1-based line number in the source file
        super().__init__(f"{code} (line {line})")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _is_blank(line: str) -> bool:
    return line.strip(" ") == ""


def _is_comment(line: str) -> bool:
    return line.lstrip(" ").startswith("#")


class _Parser:
    def __init__(self, lines: list[str], first_line_no: int) -> None:
        self.lines = lines
        self.base = first_line_no
        self.n = len(lines)

    def err(self, code: str, i: int) -> YamlSubsetError:
        return YamlSubsetError(code, self.base + min(i, max(self.n - 1, 0)))

    def skip(self, i: int) -> int:
        while i < self.n and (_is_blank(self.lines[i]) or _is_comment(self.lines[i])):
            i += 1
        return i

    # -- scalars -------------------------------------------------------------

    def single_quoted(self, s: str, pos: int, i: int) -> tuple[str, int]:
        out = []
        j = pos + 1
        while True:
            k = s.find("'", j)
            if k == -1:
                raise self.err("multiline_scalar_unsupported", i)
            out.append(s[j:k])
            if s.startswith("''", k):
                out.append("'")
                j = k + 2
                continue
            return "".join(out), k + 1

    def double_quoted(self, s: str, pos: int, i: int) -> tuple[str, int]:
        out = []
        j = pos + 1
        while j < len(s):
            ch = s[j]
            if ch == '"':
                return "".join(out), j + 1
            if ch != "\\":
                out.append(ch)
                j += 1
                continue
            if j + 1 >= len(s):
                raise self.err("multiline_scalar_unsupported", i)
            esc = s[j + 1]
            if esc in _DOUBLE_ESCAPES:
                out.append(_DOUBLE_ESCAPES[esc])
                j += 2
            elif esc == "u" and re.fullmatch(r"[0-9A-Fa-f]{4}", s[j + 2 : j + 6] or ""):
                cp = int(s[j + 2 : j + 6], 16)
                if 0xD800 <= cp <= 0xDFFF:
                    raise self.err("unsupported_escape", i)
                out.append(chr(cp))
                j += 6
            else:
                raise self.err("unsupported_escape", i)
        raise self.err("multiline_scalar_unsupported", i)

    def plain(self, s: str, i: int, flow: bool = False) -> str:
        first = s[0]
        if first in _INDICATOR_CODES:
            raise self.err(_INDICATOR_CODES[first], i)
        if first in _PLAIN_FORBIDDEN_START:
            raise self.err("ambiguous_plain_scalar", i)
        if " #" in s:
            raise self.err("inline_comment_unsupported", i)
        if ": " in s or s.endswith(":"):
            raise self.err("ambiguous_plain_scalar", i)
        if flow and any(c in s for c in ",[]{}"):
            raise self.err("ambiguous_plain_scalar", i)
        if s in _NON_STRING_WORDS or first in _NON_STRING_START or s in ("<<", "="):
            raise self.err("non_string_scalar", i)
        return s

    def inline_value(self, s: str, i: int) -> Any:
        """Parse a complete single-line value (already stripped of spaces)."""
        first = s[0]
        if first == "[":
            return self.flow_sequence(s, i)
        if first in "'\"":
            value, end = (self.single_quoted if first == "'" else self.double_quoted)(s, 0, i)
            if s[end:].strip(" "):
                raise self.err("trailing_content", i)
            return value
        return self.plain(s, i)

    def flow_sequence(self, s: str, i: int) -> list[str]:
        if not s.endswith("]"):
            raise self.err("trailing_content" if "]" in s else "multiline_scalar_unsupported", i)
        inner = s[1:-1]
        items: list[str] = []
        pos = 0
        if inner.strip(" ") == "":
            return items
        while True:
            while pos < len(inner) and inner[pos] == " ":
                pos += 1
            if pos >= len(inner):
                raise self.err("empty_value", i)
            ch = inner[pos]
            if ch in "'\"":
                value, pos = (self.single_quoted if ch == "'" else self.double_quoted)(inner, pos, i)
            else:
                end = inner.find(",", pos)
                end = len(inner) if end == -1 else end
                token = inner[pos:end].strip(" ")
                if token == "":
                    raise self.err("empty_value", i)
                value = self.plain(token, i, flow=True)
                pos = end
            items.append(value)
            while pos < len(inner) and inner[pos] == " ":
                pos += 1
            if pos >= len(inner):
                return items
            if inner[pos] != ",":
                raise self.err("trailing_content", i)
            pos += 1

    def block_scalar(self, header: str, i: int, parent_indent: int) -> tuple[str, int]:
        if not _BLOCK_HEADER.fullmatch(header):
            code = "block_keep_chomping_unsupported" if "+" in header else "block_header_unsupported"
            raise self.err(code, i)
        folded = header[0] == ">"
        strip = header.endswith("-")
        # Determine content indentation from the first non-blank line.
        j = i + 1
        while j < self.n and _is_blank(self.lines[j]):
            j += 1
        if j >= self.n or _indent(self.lines[j]) <= parent_indent:
            return "", j if j < self.n else self.n
        content_indent = _indent(self.lines[j])
        k = i + 1
        content: list[str] = []
        while k < self.n:
            line = self.lines[k]
            if _is_blank(line):
                if len(line) > content_indent:
                    raise self.err("ambiguous_block_indentation", k)
                content.append("")
            elif _indent(line) >= content_indent:
                content.append(line[content_indent:])
            else:
                break
            k += 1
        while content and content[-1] == "":
            content.pop()
        if folded:
            if any(c.startswith(" ") for c in content):
                raise self.err("folded_more_indented_unsupported", i)
            parts: list[str] = []
            empties = 0
            for c in content:
                if c == "":
                    empties += 1
                    continue
                if parts:
                    parts.append("\n" * empties if empties else " ")
                parts.append(c)
                empties = 0
            text = "".join(parts)
        else:
            text = "\n".join(content)
        if text and not strip:
            text += "\n"
        return text, k

    # -- collections ---------------------------------------------------------

    def sequence(self, i: int, ind: int) -> tuple[list[str], int]:
        items: list[str] = []
        while True:
            i = self.skip(i)
            if i >= self.n:
                return items, i
            line = self.lines[i]
            li = _indent(line)
            if li < ind:
                return items, i
            if li > ind:
                raise self.err("unexpected_indentation", i)
            body = line[li:]
            if body == "-" or body.rstrip(" ") == "-":
                raise self.err("empty_value", i)
            if not body.startswith("- "):
                return items, i
            item = body[2:].strip(" ")
            if item == "":
                raise self.err("empty_value", i)
            if item[0] in "|>":
                raise self.err("block_scalar_in_sequence_unsupported", i)
            if item[0] == "-":
                raise self.err("nesting_too_deep", i)
            items.append(self.inline_value(item, i))
            i += 1
            j = self.skip(i)
            if j < self.n and _indent(self.lines[j]) > ind:
                raise self.err("multiline_scalar_unsupported", j)

    def mapping(self, i: int, ind: int, depth: int) -> tuple[dict[str, Any], int]:
        result: dict[str, Any] = {}
        while True:
            i = self.skip(i)
            if i >= self.n:
                return result, i
            line = self.lines[i]
            li = _indent(line)
            if li < ind:
                return result, i
            if li > ind:
                raise self.err("unexpected_indentation", i)
            m = _KEY.match(line, li)
            if not m:
                body = line[li:]
                if body.startswith("- "):
                    raise self.err("unexpected_sequence", i)
                if body[:1] in _INDICATOR_CODES:
                    raise self.err(_INDICATOR_CODES[body[0]], i)
                raise self.err("invalid_mapping_line", i)
            key = m.group(1)
            if key in result:
                raise self.err("duplicate_key", i)
            rest = line[m.end():].strip(" ")
            if rest == "":
                j = self.skip(i + 1)
                if j >= self.n:
                    raise self.err("empty_value", i)
                nxt = self.lines[j]
                nind = _indent(nxt)
                is_item = nxt[nind:].startswith("- ") or nxt[nind:].rstrip(" ") == "-"
                if is_item and nind >= ind:
                    value, i = self.sequence(j, nind)
                elif nind > ind:
                    if depth >= MAX_DEPTH:
                        raise self.err("nesting_too_deep", j)
                    value, i = self.mapping(j, nind, depth + 1)
                else:
                    raise self.err("empty_value", i)
            elif rest[0] in "|>":
                value, i = self.block_scalar(rest, i, ind)
            else:
                value = self.inline_value(rest, i)
                i += 1
                j = self.skip(i)
                if j < self.n and _indent(self.lines[j]) > ind:
                    raise self.err("multiline_scalar_unsupported", j)
            result[key] = value


def parse_yaml_subset(lines: list[str], first_line_no: int = 1) -> dict[str, Any]:
    """Parse frontmatter lines (without line terminators) into a dict."""
    for idx, line in enumerate(lines):
        bad = _DISALLOWED.search(line)
        if bad:
            code = "tab_character" if bad.group() == "\t" else "disallowed_character"
            raise YamlSubsetError(code, first_line_no + idx)
        if _DOC_MARKER.match(line):
            raise YamlSubsetError("document_marker", first_line_no + idx)
    parser = _Parser(lines, first_line_no)
    start = parser.skip(0)
    if start < len(lines) and _indent(lines[start]) != 0:
        raise parser.err("unexpected_indentation", start)
    result, end = parser.mapping(start, 0, 1)
    if parser.skip(end) < len(lines):
        raise parser.err("unexpected_indentation", end)
    return result
