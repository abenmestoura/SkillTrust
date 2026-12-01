"""Evidence normalization (ST-008; EVIDENCE_SCHEMA.md; TT-008, TT-009; ADR-030).

Every piece of evidence a check returns passes through here before it reaches
the planner result. Normalization:

* enforces the semantic rules JSON Schema cannot express: deterministic id,
  known threat id, file digest and NFC path present in the manifest,
  1 <= start_line <= end_line <= line count, static native evidence is
  `suspected`, tool-authored text has no control or bidi characters;
* adds the excerpt: SHA-256 and byte length of the matched lines, with
  `text` null unless text excerpts were explicitly enabled, in which case the
  text is redacted, escaped and cut (redact.py);
* recomputes the id, which ignores `excerpt.text` (evidence/ids.py).

Any violation raises EvidenceError; the planner turns it into ERROR for the
check that produced the evidence (fail closed).
"""

from __future__ import annotations

import hashlib
import unicodedata
from dataclasses import dataclass
from typing import Any

from ..taxonomy import THREAT_IDS
from .ids import evidence_id
from .redact import excerpt_text

FIELDS = frozenset({
    "id", "file_sha256", "path", "span", "source", "threat_id", "family", "nature", "severity", "status",
    "rationale", "raw_score", "calibrated_confidence_bps", "excerpt", "related", "confirmation", "refutation",
})
REQUIRED = ("id", "file_sha256", "path", "source", "threat_id", "family", "nature", "severity", "status", "rationale")
NATURES = frozenset({"anomaly", "capability", "suspicious_intent", "violation"})
SEVERITIES = frozenset({"informative", "low", "medium", "high", "critical"})
STATUSES = frozenset({"suspected", "confirmed", "refuted"})
MAX_SAFE_TEXT = 2000
# Families whose matched lines are secrets by construction: never a text
# excerpt, even when text excerpts are enabled (ST-011, ADR-033).
NO_TEXT_FAMILIES = frozenset({"adapter-secrets"})
_BOM = b"\xef\xbb\xbf"
_FORBIDDEN = frozenset(
    [chr(c) for c in range(0x00, 0x20) if c not in (0x09, 0x0A, 0x0D)]
    + [chr(c) for c in range(0x7F, 0xA0)]
    + ["‎", "‏"] + [chr(c) for c in range(0x202A, 0x202F)] + [chr(c) for c in range(0x2066, 0x206A)]
)


class EvidenceError(ValueError):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class EvidenceOptions:
    text_excerpts: bool = False  # off by default (TT-009)


def safe_text(value: Any) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= MAX_SAFE_TEXT and not any(c in _FORBIDDEN for c in value)


def split_line_bytes(data: bytes) -> list[bytes]:
    """Lines as the parser numbers them: one leading BOM removed, CRLF/CR/LF."""
    body = data[len(_BOM):] if data.startswith(_BOM) else data
    return body.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n")


class Normalizer:
    def __init__(self, ctx: Any, options: EvidenceOptions | None = None) -> None:
        self.options = options or EvidenceOptions()
        snapshot = getattr(ctx, "snapshot", None)
        manifest = getattr(ctx, "manifest", None)
        self._data = {unicodedata.normalize("NFC", f.path): f.data for f in snapshot.files} if snapshot else {}
        self._digests = {e["path"]: e["sha256"] for e in manifest["entries"]} if manifest else {}
        self._lines: dict[str, list[bytes]] = {}

    def _lines_of(self, path: str) -> list[bytes]:
        if path not in self._lines:
            self._lines[path] = split_line_bytes(self._data[path])
        return self._lines[path]

    def _check(self, ev: Any) -> None:
        if not isinstance(ev, dict):
            raise EvidenceError("not_an_object")
        if not set(ev) <= FIELDS or any(k not in ev for k in REQUIRED):
            raise EvidenceError("bad_fields")
        if ev["id"] != evidence_id(ev):
            raise EvidenceError("id_mismatch")
        if ev["threat_id"] not in THREAT_IDS:
            raise EvidenceError("unknown_threat")
        if ev["nature"] not in NATURES or ev["severity"] not in SEVERITIES or ev["status"] not in STATUSES:
            raise EvidenceError("bad_enum")
        source = ev["source"]
        if not isinstance(source, dict):
            raise EvidenceError("bad_source")
        if source.get("kind") == "native" and ev["status"] != "suspected":
            raise EvidenceError("native_not_suspected")  # ALGORITHM.md section 3
        if (ev["status"] == "confirmed") != ("confirmation" in ev) or (ev["status"] == "refuted") != ("refutation" in ev):
            raise EvidenceError("status_record_mismatch")
        if not safe_text(ev["rationale"]):
            raise EvidenceError("unsafe_rationale")
        sha, path, span = ev["file_sha256"], ev["path"], ev.get("span")
        if sha is None:
            if path is not None or span is not None:
                raise EvidenceError("package_level_with_location")
            return
        if not isinstance(path, str) or path != unicodedata.normalize("NFC", path):
            raise EvidenceError("path_not_nfc")
        if self._digests.get(path) != sha or path not in self._data:
            raise EvidenceError("file_not_in_manifest")
        if span is not None:
            if not isinstance(span, dict) or set(span) != {"start_line", "end_line"}:
                raise EvidenceError("bad_span")
            start, end = span["start_line"], span["end_line"]
            if not all(isinstance(x, int) and not isinstance(x, bool) for x in (start, end)):
                raise EvidenceError("bad_span")
            if not 1 <= start <= end <= len(self._lines_of(path)):
                raise EvidenceError("span_out_of_range")

    def excerpt(self, ev: dict[str, Any]) -> dict[str, Any] | None:
        span = ev.get("span")
        if ev["file_sha256"] is None or span is None:
            return None
        lines = self._lines_of(ev["path"])
        matched = b"\n".join(lines[span["start_line"] - 1: span["end_line"]])
        return {
            "sha256": hashlib.sha256(matched).hexdigest(),
            "length_bytes": len(matched),
            "text": excerpt_text(matched)
            if self.options.text_excerpts and ev["family"] not in NO_TEXT_FAMILIES else None,
        }

    def normalize(self, ev: Any) -> dict[str, Any]:
        self._check(ev)
        out = {k: v for k, v in ev.items() if k != "id"}
        out["excerpt"] = self.excerpt(ev)
        out["id"] = evidence_id(out)
        return out
