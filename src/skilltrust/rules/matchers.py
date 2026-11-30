"""Declarative matchers (ST-007; RULES.md section 3; ADR-028).

No regular expressions: literals are found with `str.find`, token alternatives
by exact, prefix, suffix or substring comparison. Cost is bounded by
O(input x literals) or O(tokens x sequence length x window).
"""

from __future__ import annotations

from typing import Any

from .api import RulesetError
from .text import LogicalLine

MAX_LITERALS = 64
MAX_LITERAL_LENGTH = 128
MAX_WINDOW = 32
MAX_SEQUENCE = 8


def _is_word(ch: str) -> bool:
    return ch.isalnum() or ch in "_-"


class Alt:
    """One token alternative: `x` exact, `x*` prefix, `*x` suffix, `*x*` substring."""

    __slots__ = ("mode", "value")

    def __init__(self, pattern: str) -> None:
        if not isinstance(pattern, str) or not pattern or pattern == "*" or len(pattern) > MAX_LITERAL_LENGTH:
            raise RulesetError(f"invalid token alternative {pattern!r}")
        p = pattern.casefold()
        if len(p) > 2 and p.startswith("*") and p.endswith("*"):
            self.mode, self.value = "contains", p[1:-1]
        elif p.endswith("*"):
            self.mode, self.value = "prefix", p[:-1]
        elif p.startswith("*"):
            self.mode, self.value = "suffix", p[1:]
        else:
            self.mode, self.value = "exact", p
        if "*" in self.value:
            raise RulesetError(f"invalid token alternative {pattern!r}")

    def match(self, token: str) -> bool:
        if self.mode == "exact":
            return token == self.value
        if self.mode == "prefix":
            return token.startswith(self.value)
        if self.mode == "suffix":
            return token.endswith(self.value)
        return self.value in token


class Step:
    """The alternatives of one sequence step, grouped for C-level matching."""

    __slots__ = ("exact", "prefixes", "suffixes", "contains")

    def __init__(self, raw: Any) -> None:
        if not isinstance(raw, list) or not raw or len(raw) > MAX_LITERALS:
            raise RulesetError("token alternatives must be a non-empty list of at most 64 entries")
        alts = [Alt(p) for p in raw]
        self.exact = frozenset(a.value for a in alts if a.mode == "exact")
        self.prefixes = tuple(a.value for a in alts if a.mode == "prefix")
        self.suffixes = tuple(a.value for a in alts if a.mode == "suffix")
        self.contains = tuple(a.value for a in alts if a.mode == "contains")

    @property
    def exact_only(self) -> bool:
        return not (self.prefixes or self.suffixes or self.contains)

    def match(self, token: str) -> bool:
        return (
            token in self.exact
            or (bool(self.prefixes) and token.startswith(self.prefixes))
            or (bool(self.suffixes) and token.endswith(self.suffixes))
            or any(c in token for c in self.contains)
        )

    def present(self, index: dict[str, list[int]]) -> bool:
        """False only if no token of the line can match (cheap pre-check)."""
        if not self.exact_only:
            return True
        return any(t in index for t in self.exact)

    def candidates(self, index: dict[str, list[int]]) -> list[int]:
        if self.exact_only:
            found = [i for t in self.exact if t in index for i in index[t]]
        else:
            found = [i for t, where in index.items() if self.match(t) for i in where]
        found.sort()
        return found


class LiteralAny:
    def __init__(self, spec: dict[str, Any]) -> None:
        literals = spec.get("literals")
        if not isinstance(literals, list) or not literals or len(literals) > MAX_LITERALS:
            raise RulesetError("literal_any needs 1..64 literals")
        for lit in literals:
            if not isinstance(lit, str) or not lit or len(lit) > MAX_LITERAL_LENGTH:
                raise RulesetError("invalid literal")
        self.boundary = bool(spec.get("boundary", False))
        self.compact = bool(spec.get("compact", False))
        folded = [lit.casefold() for lit in literals]
        self.literals = ["".join(lit.split()) for lit in folded] if self.compact else folded

    def match(self, line: LogicalLine) -> dict[str, Any] | None:
        text = line.compact if self.compact else line.folded
        for lit in self.literals:
            start = text.find(lit)
            while start != -1:
                end = start + len(lit)
                if not self.boundary or (
                    (start == 0 or not _is_word(text[start - 1])) and (end == len(text) or not _is_word(text[end]))
                ):
                    return {}
                start = text.find(lit, start + 1)
        return None


class TokenSequence:
    def __init__(self, spec: dict[str, Any]) -> None:
        sequences = spec.get("sequences")
        if not isinstance(sequences, list) or not sequences or len(sequences) > MAX_LITERALS:
            raise RulesetError("token_sequence needs 1..64 sequences")
        self.sequences = []
        for seq in sequences:
            if not isinstance(seq, list) or not seq or len(seq) > MAX_SEQUENCE:
                raise RulesetError("a sequence has 1..8 steps")
            self.sequences.append([Step(step) for step in seq])
        window = spec.get("window_tokens", 8)
        if not isinstance(window, int) or isinstance(window, bool) or not 1 <= window <= MAX_WINDOW:
            raise RulesetError("window_tokens must be 1..32")
        self.window = window
        self.break_on = frozenset(t.casefold() for t in spec.get("break_on", []))

    def match(self, line: LogicalLine) -> dict[str, Any] | None:
        tokens = line.tokens
        if not tokens:
            return None
        index = line.positions
        n = len(tokens)
        for seq in self.sequences:
            if not all(step.present(index) for step in seq):
                continue
            rest = seq[1:]
            for i in seq[0].candidates(index):
                pos = i
                for step in rest:
                    found = -1
                    for j in range(pos + 1, min(n, pos + 1 + self.window)):
                        token = tokens[j]
                        if token in self.break_on:
                            break
                        if step.match(token):
                            found = j
                            break
                    if found == -1:
                        break
                    pos = found
                else:
                    return {}
        return None


class CodepointSet:
    def __init__(self, spec: dict[str, Any]) -> None:
        ranges = spec.get("ranges")
        if not isinstance(ranges, list) or not ranges or len(ranges) > MAX_LITERALS:
            raise RulesetError("codepoint_set needs 1..64 ranges")
        self.ranges = []
        for r in ranges:
            lo_s, _, hi_s = str(r).partition("-")
            try:
                lo = int(lo_s, 16)
                hi = int(hi_s or lo_s, 16)
            except ValueError:
                raise RulesetError(f"invalid range {r!r}") from None
            if not 0 <= lo <= hi <= 0x10FFFF:
                raise RulesetError(f"invalid range {r!r}")
            self.ranges.append((lo, hi))
        self.chars = frozenset(chr(c) for lo, hi in self.ranges for c in range(lo, hi + 1)) if sum(
            hi - lo + 1 for lo, hi in self.ranges) <= 4096 else None
        if self.chars is None:
            raise RulesetError("codepoint_set ranges cover more than 4096 code points")

    def match(self, line: LogicalLine) -> dict[str, Any] | None:
        count = sum(1 for ch in line.text if ch in self.chars)
        return {"count": count} if count else None


class AnyOf:
    def __init__(self, spec: dict[str, Any], build) -> None:
        matchers = spec.get("matchers")
        if not isinstance(matchers, list) or not matchers or len(matchers) > 16:
            raise RulesetError("any_of needs 1..16 matchers")
        self.matchers = [build(m, nested=True) for m in matchers]

    def match(self, line: LogicalLine) -> dict[str, Any] | None:
        for m in self.matchers:
            values = m.match(line)
            if values is not None:
                return values
        return None
