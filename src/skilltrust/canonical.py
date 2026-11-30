"""RFC 8785 JSON Canonicalization Scheme (JCS) for SkillTrust payloads (ADR-011).

Reproducible payloads contain no floating-point numbers, so this implements the
subset of JCS needed for null, booleans, integers, strings, arrays and objects:

* integers are limited to the I-JSON safe range |n| <= 2**53 - 1 and printed
  in decimal (identical to ECMAScript number serialization in that range);
* floats are refused (ADR-011);
* strings use the minimal ECMAScript JSON.stringify escaping and are emitted
  as UTF-8; lone surrogates are refused;
* object keys are sorted by their UTF-16 code units (RFC 8785 section 3.2.3).
"""

from __future__ import annotations

from typing import Any

MAX_SAFE_INTEGER = 2**53 - 1

_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


class CanonicalizationError(ValueError):
    """The value cannot be canonicalized under the SkillTrust JCS profile."""


def _string(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise CanonicalizationError("lone surrogate in string") from None
    out = ['"']
    for ch in value:
        escaped = _ESCAPES.get(ch)
        if escaped is not None:
            out.append(escaped)
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _serialize(value: Any, depth: int) -> str:
    if depth > 64:
        raise CanonicalizationError("nesting too deep")
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if type(value) is int:
        if abs(value) > MAX_SAFE_INTEGER:
            raise CanonicalizationError("integer outside the I-JSON safe range")
        return str(value)
    if isinstance(value, float):
        raise CanonicalizationError("floats are not allowed in reproducible payloads (ADR-011)")
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_serialize(v, depth + 1) for v in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise CanonicalizationError("object keys must be strings")
        items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(f"{_string(k)}:{_serialize(v, depth + 1)}" for k, v in items) + "}"
    raise CanonicalizationError(f"unsupported type {type(value).__name__}")


def canonicalize(value: Any) -> bytes:
    """Return the JCS (RFC 8785) UTF-8 encoding of `value`."""
    return _serialize(value, 0).encode("utf-8")
