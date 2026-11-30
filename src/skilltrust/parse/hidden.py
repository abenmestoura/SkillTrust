"""Hidden-content inventory (ST-005; STT-021).

Inventories characters and constructs that are invisible or misleading when
rendered but visible to a model: Unicode tag characters, zero-width and bidi
controls, other invisible or format characters, control characters, and HTML
comments. The inventory is data only: it records positions and code points,
never the hidden text itself (excerpts are off by default, TT-009).

Determinism note: the explicit character classes are fixed. The catch-all
``format`` (category Cf) and ``private_use`` (Co) classes follow the Unicode
database of the running Python, so a character assigned in a newer Unicode
version may be classified differently across Python versions.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

_BIDI = frozenset("؜‎‏‪‫‬‭‮⁦⁧⁨⁩")
_ZERO_WIDTH = frozenset("​‌‍⁠﻿᠎")
_INVISIBLE = frozenset("­͏ᅟᅠ឴឵⁡⁢⁣⁤ㅤﾠ")
_LINE_BREAK = re.compile(r"\r\n|\r|\n")
_HTML_COMMENT_OPEN = "<!--"
_HTML_COMMENT_CLOSE = "-->"
_MAX_CODEPOINTS = 16


@dataclass(frozen=True, slots=True)
class HiddenRun:
    """A run of hidden content. Lines are 1-based and inclusive; `column` is the
    1-based code-point column of the first character on `start_line`."""

    kind: str
    start_line: int
    end_line: int
    column: int
    length: int  # code points
    codepoints: tuple[str, ...] = ()  # distinct "U+XXXX" values, sorted, capped


def classify(ch: str) -> str | None:
    if ch in "\t\n\r":
        return None
    o = ord(ch)
    if o < 0x20 or 0x7F <= o <= 0x9F:
        return "control"
    if 0xE0000 <= o <= 0xE007F:
        return "tag"
    if ch in _BIDI:
        return "bidi"
    if ch in _ZERO_WIDTH:
        return "zero_width"
    if 0xFE00 <= o <= 0xFE0F or 0xE0100 <= o <= 0xE01EF:
        return "variation_selector"
    if ch in _INVISIBLE:
        return "invisible"
    category = unicodedata.category(ch)
    if category == "Cf":
        return "format"
    if category == "Co":
        return "private_use"
    return None


def split_lines(text: str) -> list[str]:
    """Split on CRLF, CR or LF (YAML and CommonMark line breaks only)."""
    return _LINE_BREAK.split(text)


def _codepoints(chars: str) -> tuple[str, ...]:
    return tuple(sorted({f"U+{ord(c):04X}" for c in chars}))[:_MAX_CODEPOINTS]


def _line_of(starts: list[int], offset: int) -> int:
    lo, hi = 0, len(starts) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if starts[mid] <= offset:
            lo = mid
        else:
            hi = mid - 1
    return lo + 1


def inventory_hidden(text: str, first_line: int = 1) -> tuple[HiddenRun, ...]:
    """Return hidden-content runs in `text`, sorted by position then kind."""
    runs: list[HiddenRun] = []
    for idx, line in enumerate(split_lines(text)):
        line_no = first_line + idx
        col = 0
        while col < len(line):
            kind = classify(line[col])
            if kind is None:
                col += 1
                continue
            end = col + 1
            while end < len(line) and classify(line[end]) == kind:
                end += 1
            runs.append(HiddenRun(kind, line_no, line_no, col + 1, end - col, _codepoints(line[col:end])))
            col = end

    starts = [0] + [m.end() for m in _LINE_BREAK.finditer(text)]
    pos = 0
    while True:
        open_at = text.find(_HTML_COMMENT_OPEN, pos)
        if open_at == -1:
            break
        close_at = text.find(_HTML_COMMENT_CLOSE, open_at + len(_HTML_COMMENT_OPEN))
        start_line = _line_of(starts, open_at)
        column = open_at - starts[start_line - 1] + 1
        if close_at == -1:
            # Unterminated: everything after it is hidden when rendered.
            end_line = len(starts)
            runs.append(HiddenRun("html_comment_unterminated", start_line + first_line - 1,
                                  end_line + first_line - 1, column, len(text) - open_at))
            break
        end = close_at + len(_HTML_COMMENT_CLOSE)
        end_line = _line_of(starts, end - 1)
        runs.append(HiddenRun("html_comment", start_line + first_line - 1, end_line + first_line - 1,
                              column, end - open_at))
        pos = end
    runs.sort(key=lambda r: (r.start_line, r.column, r.kind))
    return tuple(runs)
