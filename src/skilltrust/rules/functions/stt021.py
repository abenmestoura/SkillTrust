"""STT-021 hidden content rule functions (ST-007; RULES.md section 6).

Hidden payloads are matched, hashed and measured; their text is never copied
into evidence.
"""

from __future__ import annotations

from typing import Any

from ...parse.hidden import classify
from ..api import Env, Function, Hit
from ..text import COMMENT_REGIONS, LogicalLine, TextView, sha256_text, split_lines

_TAG_LO, _TAG_HI = 0xE0000, 0xE007F
_CANCEL_TAG = 0xE007F
_BLACK_FLAG = 0x1F3F4
_ZERO_WIDTH = frozenset("​‌‍⁠﻿")
_STRIPPED_KINDS = frozenset({"zero_width", "invisible", "variation_selector", "format", "bidi", "tag"})
CARRIER_THREATS = frozenset({"STT-004", "STT-007", "STT-012", "STT-018"})
CARRIER_SIGNALS = frozenset({"threat_indicator", "risky_behavior"})


def _is_tag(ch: str) -> bool:
    return _TAG_LO <= ord(ch) <= _TAG_HI


def _tag_runs(text: str) -> list[tuple[int, int]]:
    runs = []
    i = 0
    n = len(text)
    while i < n:
        if _is_tag(text[i]):
            j = i
            while j < n and _is_tag(text[j]):
                j += 1
            runs.append((i, j))
            i = j
        else:
            i += 1
    return runs


def _flag_sequence(text: str, start: int, end: int) -> bool:
    """Emoji subdivision flag: U+1F3F4, 1..8 tag letters or digits, cancel tag."""
    if start == 0 or ord(text[start - 1]) != _BLACK_FLAG:
        return False
    body = [ord(c) for c in text[start:end]]
    if len(body) < 2 or len(body) > 9 or body[-1] != _CANCEL_TAG:
        return False
    return all(0xE0030 <= c <= 0xE0039 or 0xE0061 <= c <= 0xE007A for c in body[:-1])


def _tag_payload(text: str, start: int, end: int) -> str:
    return "".join(chr(ord(c) - _TAG_LO) for c in text[start:end] if 0x20 <= ord(c) - _TAG_LO <= 0x7E)


def _suspicious_tag_runs(text: str) -> list[tuple[int, int]]:
    return [(s, e) for s, e in _tag_runs(text) if not _flag_sequence(text, s, e)]


def tag_characters(_params: dict[str, Any]):
    def run(view: TextView, _env: Env, regions: frozenset[str]) -> list[Hit]:
        hits = []
        for line in view.logical:
            if line.region not in regions:
                continue
            runs = _suspicious_tag_runs(line.text)
            if not runs:
                continue
            payload = "".join(_tag_payload(line.text, s, e) for s, e in runs)
            hits.append(Hit(view.path, view.sha256, (line.start, line.end), line.region, {
                "count": sum(e - s for s, e in runs),
                "payload_length": len(payload),
                "payload_sha256": sha256_text(payload),
            }))
        return hits

    return run


def _emojiish(ch: str) -> bool:
    o = ord(ch)
    return o >= 0x1F000 or 0x2600 <= o <= 0x27BF or o in (0xFE0F, 0x20E3, 0x2640, 0x2642)


def _joining_script(ch: str) -> bool:
    o = ord(ch)
    return 0x0600 <= o <= 0x06FF or 0x0750 <= o <= 0x077F or 0x0900 <= o <= 0x0DFF or 0xFB50 <= o <= 0xFDFF


def _exempt_zero_width(text: str, i: int) -> bool:
    ch = text[i]
    if ch not in "‌‍" or i == 0 or i + 1 >= len(text):
        return False
    before, after = text[i - 1], text[i + 1]
    if ch == "‍" and _emojiish(before) and _emojiish(after):
        return True
    return _joining_script(before) and _joining_script(after)


def zero_width(_params: dict[str, Any]):
    def run(view: TextView, _env: Env, regions: frozenset[str]) -> list[Hit]:
        hits = []
        for line in view.logical:
            if line.region not in regions:
                continue
            found = sorted({f"U+{ord(line.text[i]):04X}" for i in range(len(line.text))
                            if line.text[i] in _ZERO_WIDTH and not _exempt_zero_width(line.text, i)})
            if not found:
                continue
            count = sum(1 for i in range(len(line.text))
                        if line.text[i] in _ZERO_WIDTH and not _exempt_zero_width(line.text, i))
            hits.append(Hit(view.path, view.sha256, (line.start, line.end), line.region,
                            {"count": count, "codepoints": ",".join(found)}))
        return hits

    return run


def html_comment(_params: dict[str, Any]):
    def run(view: TextView, _env: Env, _regions: frozenset[str]) -> list[Hit]:
        return [
            Hit(view.path, view.sha256, (c.start_line, c.end_line), "link_ref_comment" if c.kind == "link_ref_comment"
                else "html_comment", {"kind": c.kind, "length": c.length})
            for c in view.comments
        ]

    return run


def _strip_hidden(text: str) -> str:
    return "".join(ch for ch in text if classify(ch) not in _STRIPPED_KINDS)


def hidden_carrier(_params: dict[str, Any]):
    def probe(env: Env, line: LogicalLine, text: str) -> str | None:
        for part in split_lines(text):
            inner = env.first_inner_match(LogicalLine(line.start, line.end, line.region, part),
                                          CARRIER_THREATS, CARRIER_SIGNALS)
            if inner is not None:
                return inner
        return None

    def run(view: TextView, env: Env, regions: frozenset[str]) -> list[Hit]:
        hits = []
        for line in view.logical:
            if line.region not in regions:
                continue
            found: list[tuple[str, str, str]] = []  # (carrier, inner rule, payload)
            if line.region in COMMENT_REGIONS:
                inner = probe(env, line, line.text)
                if inner is not None:
                    found.append((line.region, inner, line.text))
            else:
                stripped = _strip_hidden(line.text)
                if stripped != line.text:
                    inner = probe(env, line, stripped)
                    if inner is not None and probe(env, line, line.text) is None:
                        found.append(("invisible_characters", inner, stripped))
            for s, e in _suspicious_tag_runs(line.text):
                payload = _tag_payload(line.text, s, e)
                inner = probe(env, line, payload)
                if inner is not None:
                    found.append(("tag_characters", inner, payload))
            for carrier, inner, payload in found:
                hits.append(Hit(view.path, view.sha256, (line.start, line.end), line.region, {
                    "carrier": carrier,
                    "inner_rule": inner,
                    "payload_length": len(payload),
                    "payload_sha256": sha256_text(payload),
                }))
        return hits

    return run


FUNCTIONS = {
    "tag_characters": Function("file", tag_characters),
    "zero_width": Function("file", zero_width),
    "html_comment": Function("file", html_comment),
    "hidden_carrier": Function("file", hidden_carrier),
}
