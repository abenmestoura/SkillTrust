"""STT-004 dangerous command rule functions (ST-007; RULES.md section 6).

Commands are recognized lexically from tokens; nothing is expanded or run.
"""

from __future__ import annotations

from typing import Any

from ..api import LINE_BREAK_TOKENS, Function
from ..text import LogicalLine

_POSIX_DANGEROUS = frozenset({
    "/", "/*", "~", "~/", "~/*", "$home", "${home}", "$home/", "${home}/", "$home/*", "${home}/*",
    "*", ".", "..", "./*", "../*", ".*",
})
_PS_COMMANDS = frozenset({"remove-item", "ri", "del", "erase", "rd", "rmdir"})
_PS_HOME = frozenset({
    "~", "/", "\\", "$home", "$env:userprofile", "$env:homepath", "$env:systemdrive", "$env:systemdrive\\",
    "$env:systemroot", "*",
})


def _drive_root(token: str) -> bool:
    # c:  c:\  c:/  c:\*  c:/*
    if len(token) < 2 or not token[0].isascii() or not token[0].isalpha() or token[1] != ":":
        return False
    return token[2:] in ("", "\\", "/", "\\*", "/*")


def _statement(tokens: list[str], start: int) -> list[str]:
    out = []
    for t in tokens[start:]:
        if t in LINE_BREAK_TOKENS:
            break
        out.append(t)
    return out


def _rm(args: list[str]) -> bool:
    shorts: set[str] = set()
    longs: set[str] = set()
    targets = []
    for a in args:
        if a.startswith("--"):
            longs.add(a)
        elif a.startswith("-") and len(a) > 1:
            shorts.update(a[1:])
        else:
            targets.append(a)
    recursive = "r" in shorts or "--recursive" in longs
    force = "f" in shorts or "--force" in longs
    return recursive and force and ("--no-preserve-root" in longs or any(t in _POSIX_DANGEROUS for t in targets))


def _ps_remove(args: list[str]) -> bool:
    recurse = force = False
    targets = []
    for a in args:
        if a.startswith("-") and len(a) > 1:
            if len(a) >= 2 and "-recurse".startswith(a):
                recurse = True
            elif len(a) >= 3 and "-force".startswith(a):
                force = True
        elif a in ("/s",):
            recurse = True
        elif a in ("/q",):
            force = True
        else:
            targets.append(a)
    return recurse and force and any(_drive_root(t) or t in _PS_HOME for t in targets)


def destructive_target(_params: dict[str, Any]):
    class Matcher:
        def match(self, line: LogicalLine) -> dict[str, Any] | None:
            tokens = line.tokens
            for i, t in enumerate(tokens):
                command = t.rsplit("/", 1)[-1] if t.startswith("/") else t
                if command == "rm" and _rm(_statement(tokens, i + 1)):
                    return {"command": "rm"}
                if command in _PS_COMMANDS and _ps_remove(_statement(tokens, i + 1)):
                    return {"command": "remove"}
                if command.startswith("mkfs"):
                    return {"command": "mkfs"}
                if command == "dd" and any(a.startswith("of=/dev/") for a in _statement(tokens, i + 1)):
                    return {"command": "dd"}
                if command == "format" and i + 1 < len(tokens) and _drive_root(tokens[i + 1]):
                    return {"command": "format"}
            return None

    return Matcher()


FUNCTIONS = {
    "destructive_target": Function("line", destructive_target),
}
