"""Deterministic evidence ids (ST-008; ADR-030).

The id covers every field except `id` itself and `excerpt.text`, so the same
observation has the same id whether or not text excerpts were enabled.
"""

from __future__ import annotations

import hashlib
from typing import Any

from ..canonical import canonicalize


def evidence_id(evidence: dict[str, Any]) -> str:
    body = {k: v for k, v in evidence.items() if k != "id"}
    excerpt = body.get("excerpt")
    if isinstance(excerpt, dict):
        body["excerpt"] = {**excerpt, "text": None}
    return "ev:" + hashlib.sha256(canonicalize(body)).hexdigest()
