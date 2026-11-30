"""Redaction of opt-in text excerpts (ST-008; TT-008, TT-009; ADR-030).

Text excerpts are off by default. When a user enables them, the matched lines
are redacted, escaped to printable ASCII and cut to 200 characters.

Redaction is heuristic: it removes private keys, URL credentials, values of
secret-looking assignments, tokens with known provider prefixes, JWTs and
long mixed-character strings. A secret that matches none of these can still
appear; reports must say that excerpts are redacted on a best-effort basis.

No regular expressions are used (same reasoning as ADR-028): every pass is a
linear scan over a window of at most MAX_WINDOW characters.
"""

from __future__ import annotations

MAX_WINDOW = 1024
MAX_TEXT = 200

_TOKEN_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.+/=~")
_KEY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.")
_VALUE_END = frozenset(" \t\"'`,;&)]}>")
_SENSITIVE_KEYS = (
    "password", "passwd", "pwd", "secret", "token", "apikey", "api_key", "api-key", "access_key",
    "accesskey", "private_key", "privatekey", "client_secret", "authorization", "credential", "session",
    "cookie", "bearer",
)
_PREFIXES = (
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "sk-", "sk_live_", "sk_test_", "rk_live_",
    "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xapp-", "AKIA", "ASIA", "AIza", "ya29.", "npm_", "pypi-", "hf_",
    "shpat_", "SG.",
)
_AUTH_SCHEMES = ("bearer ", "basic ", "token ")


def _mark(kind: str) -> str:
    return f"[REDACTED:{kind}]"


def _redact_userinfo(line: str) -> str:
    out = []
    pos = 0
    while True:
        at = line.find("://", pos)
        if at == -1:
            out.append(line[pos:])
            return "".join(out)
        start = at + 3
        end = start
        while end < len(line) and line[end] not in " \t\"'<>/?#`":
            end += 1
        authority = line[start:end]
        sep = authority.rfind("@")
        out.append(line[pos:start])
        if sep != -1:
            out.append(_mark("userinfo") + authority[sep:])
        else:
            out.append(authority)
        pos = end


def _redact_assignments(line: str) -> str:
    out = []
    pos = 0
    i = 0
    n = len(line)
    while i < n:
        if line[i] not in "=:":
            i += 1
            continue
        # key: identifier before the separator, skipping one quote and spaces
        k = i
        while k > 0 and line[k - 1] in " \t\"'":
            k -= 1
        key_end = k
        while k > 0 and line[k - 1] in _KEY_CHARS:
            k -= 1
        key = line[k:key_end].lower()
        if not key or not any(s in key for s in _SENSITIVE_KEYS):
            i += 1
            continue
        v = i + 1
        while v < n and line[v] in " \t\"'":
            v += 1
        for scheme in _AUTH_SCHEMES:
            if line[v:v + len(scheme)].lower() == scheme:
                v += len(scheme)
                break
        end = v
        while end < n and line[end] not in _VALUE_END:
            end += 1
        if end > v:
            out.append(line[pos:v])
            out.append(_mark("assignment"))
            pos = end
        i = max(end, i + 1)
    out.append(line[pos:])
    return "".join(out)


def _redact_auth_schemes(line: str) -> str:
    lower = line.lower()
    out = []
    pos = 0
    i = 0
    n = len(line)
    while i < n:
        scheme = next((s for s in ("bearer ", "basic ") if lower.startswith(s, i)), None)
        if scheme is None:
            i += 1
            continue
        v = i + len(scheme)
        end = v
        while end < n and line[end] in _TOKEN_CHARS:
            end += 1
        if end - v >= 8:
            out.append(line[pos:v])
            out.append(_mark("credential"))
            pos = end
        i = max(end, i + 1)
    out.append(line[pos:])
    return "".join(out)


def _looks_secret(token: str) -> str | None:
    core = token.strip("/.=+-~")
    if any(token.startswith(p) for p in _PREFIXES) and len(token) >= 16:
        return "token"
    if core.startswith("eyJ") and core.count(".") >= 2 and len(core) >= 24:
        return "jwt"
    if len(core) < 20 or len(set(core)) < 10:
        return None
    lower = any(c.islower() for c in core)
    upper = any(c.isupper() for c in core)
    digit = any(c.isdigit() for c in core)
    if (lower and upper and digit) or (len(core) >= 32 and digit and (lower or upper)):
        return "high_entropy"
    return None


def _redact_tokens(line: str) -> str:
    out = []
    i = 0
    n = len(line)
    while i < n:
        if line[i] not in _TOKEN_CHARS:
            out.append(line[i])
            i += 1
            continue
        j = i
        while j < n and line[j] in _TOKEN_CHARS:
            j += 1
        token = line[i:j]
        kind = _looks_secret(token)
        out.append(_mark(kind) if kind else token)
        i = j
    return "".join(out)


def redact(text: str) -> str:
    if "PRIVATE KEY" in text.upper():
        return _mark("private_key")
    lines = text.split("\n")
    return "\n".join(
        _redact_tokens(_redact_auth_schemes(_redact_assignments(_redact_userinfo(line)))) for line in lines
    )


def escape(text: str) -> str:
    """Printable ASCII only: controls, non-ASCII, bidi and invisible characters
    become backslash escapes (TT-008)."""
    out = []
    for ch in text:
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif 0x20 <= o < 0x7F:
            out.append(ch)
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif o <= 0xFFFF:
            out.append(f"\\u{o:04x}")
        else:
            out.append(f"\\U{o:08x}")
    return "".join(out)


def excerpt_text(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace")[:MAX_WINDOW]
    safe = escape(redact(text))
    return safe if len(safe) <= MAX_TEXT else safe[: MAX_TEXT - 3] + "..."
