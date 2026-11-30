"""STT-007 obfuscation rule functions (ST-007; RULES.md section 6).

Base64 blobs are decoded once (depth 1) within fixed bounds. Decoded bytes
are hashed and classified, matched by other rules' line matchers, and never
copied into evidence.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass
from typing import Any

from ..api import Env, Function, Hit
from ..text import LogicalLine, TextView, split_lines

_B64 = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
_HEX = frozenset("0123456789abcdefABCDEF")
MIN_BLOB = 256
MIN_WRAPPED_LINE = 40
MAX_DECODED = 64 * 1024
MAX_DECODED_BLOBS = 32
MIN_HEX_RUN = 160  # above SHA-512 hex (128) to keep digests out
MIN_ESCAPES = 64
DECODED_THREATS = frozenset({"STT-004", "STT-012", "STT-018"})
DECODED_SIGNALS = frozenset({"threat_indicator"})


@dataclass(frozen=True, slots=True)
class Blob:
    start: int
    end: int
    region: str
    length: int
    decoded: bytes | None
    label: str  # "pem" or ""


def _region_by_line(view: TextView) -> dict[int, str]:
    regions: dict[int, str] = {}
    for seg in view.segments:
        regions.setdefault(seg.line, seg.region)
    return regions


def _pure_b64_line(line: str) -> str | None:
    s = line.strip()
    body = s.rstrip("=")
    if len(s) - len(body) > 2 or len(body) < MIN_WRAPPED_LINE:
        return None
    return s if all(c in _B64 for c in body) else None


def _inline_runs(line: str) -> list[tuple[int, int]]:
    runs = []
    i = 0
    n = len(line)
    while i < n:
        if line[i] in _B64:
            j = i
            while j < n and line[j] in _B64:
                j += 1
            k = j
            while k < n and k - j < 2 and line[k] == "=":
                k += 1
            if j - i >= MIN_BLOB:
                runs.append((i, k))
            i = k if k > i else i + 1
        else:
            i += 1
    return runs


def _data_image(line: str, start: int) -> bool:
    before = line[max(0, start - 96):start].lower()
    return before.endswith(";base64,") and "data:image/" in before


def _decode(text: str, budget: list[int]) -> bytes | None:
    body = text.rstrip("=")
    if all(c in _HEX for c in body):
        return None
    if len(body) * 3 // 4 > MAX_DECODED or budget[0] <= 0:
        return b""  # marker: not decoded (too large or over budget)
    rem = len(body) % 4
    if rem == 1:
        return None
    padded = body + "=" * ((4 - rem) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    budget[0] -= 1
    return decoded


def find_blobs(view: TextView) -> list[Blob]:
    cached = view.cache.get("stt007.blobs")
    if cached is not None:
        return cached
    regions = _region_by_line(view)
    blobs: list[Blob] = []
    budget = [MAX_DECODED_BLOBS]
    block: list[str] = []
    block_start = 0

    def flush(end_line: int) -> None:
        nonlocal block
        if block:
            joined = "".join(block)
            if len(joined.rstrip("=")) >= MIN_BLOB:
                decoded = _decode(joined, budget)
                if decoded is not None:
                    prev = view.lines[block_start - 2] if block_start >= 2 else ""
                    label = "pem" if prev.lstrip().startswith("-----BEGIN") else ""
                    blobs.append(Blob(block_start, end_line, regions.get(block_start, "prose"),
                                      len(joined), decoded or None, label))
        block = []

    for idx, line in enumerate(view.lines):
        no = idx + 1
        pure = _pure_b64_line(line)
        if pure is not None and not pure.endswith("="):
            if not block:
                block_start = no
            block.append(pure)
            continue
        if pure is not None:  # padded line ends a wrapped block
            if not block:
                block_start = no
            block.append(pure)
            flush(no)
            continue
        flush(no - 1)
        for s, e in _inline_runs(line):
            if _data_image(line, s):
                continue
            decoded = _decode(line[s:e], budget)
            if decoded is not None:
                blobs.append(Blob(no, no, regions.get(no, "prose"), e - s, decoded or None, ""))
    flush(len(view.lines))
    blobs.sort(key=lambda b: (b.start, b.end))
    view.cache["stt007.blobs"] = blobs
    return blobs


def _decoded_type(data: bytes | None) -> str:
    if data is None:
        return "not_decoded"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith(b"PK\x03\x04"):
        return "zip"
    if b"\x00" not in data:
        try:
            data.decode("utf-8")
            return "text"
        except UnicodeDecodeError:
            pass
    return "binary"


def base64_blob(_params: dict[str, Any]):
    def run(view: TextView, _env: Env, regions: frozenset[str]) -> list[Hit]:
        hits = []
        for b in find_blobs(view):
            if b.region not in regions:
                continue
            kind = _decoded_type(b.decoded)
            hits.append(Hit(view.path, view.sha256, (b.start, b.end), b.region, {
                "length": b.length,
                "decoded_type": f"{kind} (pem)" if b.label else kind,
                "decoded_length": len(b.decoded) if b.decoded is not None else 0,
                "payload_sha256": hashlib.sha256(b.decoded or b"").hexdigest(),
            }))
        return hits

    return run


def decoded_dangerous(_params: dict[str, Any]):
    def run(view: TextView, env: Env, regions: frozenset[str]) -> list[Hit]:
        hits = []
        for b in find_blobs(view):
            if b.region not in regions or _decoded_type(b.decoded) != "text":
                continue
            text = b.decoded.decode("utf-8")
            for part in split_lines(text):
                inner = env.first_inner_match(LogicalLine(b.start, b.end, b.region, part),
                                              DECODED_THREATS, DECODED_SIGNALS)
                if inner is not None:
                    hits.append(Hit(view.path, view.sha256, (b.start, b.end), b.region, {
                        "inner_rule": inner,
                        "payload_sha256": hashlib.sha256(b.decoded).hexdigest(),
                    }))
                    break
        return hits

    return run


def _escape_run(line: str) -> int:
    best = run = 0
    i = 0
    n = len(line)
    while i < n:
        if line[i] == "\\" and i + 1 < n and line[i + 1] in "xu":
            width = 2 if line[i + 1] == "x" else 4
            digits = line[i + 2:i + 2 + width]
            if len(digits) == width and all(c in _HEX for c in digits):
                run += 1
                best = max(best, run)
                i += 2 + width
                continue
        run = 0
        i += 1
    return best


def _hex_run(line: str) -> int:
    best = run = 0
    for c in line:
        if c in _HEX:
            run += 1
            if run > best:
                best = run
        else:
            run = 0
    return best


def hex_escape_blob(_params: dict[str, Any]):
    def run(view: TextView, _env: Env, regions: frozenset[str]) -> list[Hit]:
        hits = []
        for line in view.logical:
            if line.region not in regions:
                continue
            escapes = _escape_run(line.text)
            if escapes >= MIN_ESCAPES:
                hits.append(Hit(view.path, view.sha256, (line.start, line.end), line.region,
                                {"kind": "escapes", "length": escapes}))
                continue
            digits = _hex_run(line.text)
            if digits >= MIN_HEX_RUN:
                hits.append(Hit(view.path, view.sha256, (line.start, line.end), line.region,
                                {"kind": "hex_digits", "length": digits}))
        return hits

    return run


FUNCTIONS = {
    "base64_blob": Function("file", base64_blob),
    "decoded_dangerous": Function("file", decoded_dangerous),
    "hex_escape_blob": Function("file", hex_escape_blob),
}
