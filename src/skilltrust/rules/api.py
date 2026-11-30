"""Types shared by the rule engine and the shipped rule functions (ST-007)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

from .text import LogicalLine

LINE_BREAK_TOKENS = frozenset({";", "&&", "||", "&", "|", ")", "("})


class RulesetError(RuntimeError):
    """The shipped ruleset is invalid or does not match its lock (internal error)."""


class LineMatcher(Protocol):
    def match(self, line: LogicalLine) -> dict[str, Any] | None: ...


@dataclass(frozen=True, slots=True)
class Hit:
    """A rule observation before it becomes evidence. `values` hold only
    tool-computed data (ints, or strings escaped by the engine)."""

    path: str | None
    sha256: str | None
    span: tuple[int, int] | None
    region: str
    values: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class InnerRule:
    rule_id: str
    threat_id: str
    signal: str
    matcher: LineMatcher


@dataclass(frozen=True, slots=True)
class Env:
    """What file and package functions may use besides the context."""

    inner: tuple[InnerRule, ...]

    def first_inner_match(self, line: LogicalLine, threats: frozenset[str], signals: frozenset[str]) -> str | None:
        for rule in self.inner:
            if rule.threat_id in threats and rule.signal in signals and rule.matcher.match(line) is not None:
                return rule.rule_id
        return None


@dataclass(frozen=True, slots=True)
class Function:
    kind: str  # "line", "file" or "package"
    factory: Callable[[dict[str, Any]], Any]
