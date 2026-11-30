"""Deterministic package manifest and digest (ST-004; ADR-011, ADR-012, ADR-023).

The manifest is a pure function of the snapshot's paths and raw bytes, so the
same content yields the same `manifest_sha256` on every OS and for directory
and ZIP intake alike:

* paths are NFC-normalized and sorted by their UTF-8 bytes;
* file digests are SHA-256 over raw bytes (no newline or encoding changes);
* file modes, timestamps and intake details are excluded (ADR-023).
"""

from __future__ import annotations

import hashlib
import unicodedata
from typing import Any

from .canonical import canonicalize
from .intake.model import IntakeRejected, Snapshot
from .intake.paths import collision_key

MANIFEST_SCHEMA = "0.2"
DIGEST_ALGORITHM = "sha256-raw-bytes"


def build_manifest(snapshot: Snapshot) -> dict[str, Any]:
    """Return a schema-valid manifest (schemas/manifest.schema.json)."""
    if not snapshot.files:
        raise IntakeRejected("empty_package")
    entries = []
    seen: set[str] = set()
    for f in snapshot.files:
        path = unicodedata.normalize("NFC", f.path)
        key = collision_key(path)
        if key in seen:  # intake guarantees uniqueness; re-checked defensively
            raise IntakeRejected("path_collision", path)
        seen.add(key)
        digest = hashlib.sha256(f.data).hexdigest()
        if digest != f.sha256:
            raise ValueError("snapshot digest does not match its bytes")
        entries.append({"path": path, "sha256": digest, "size_bytes": len(f.data)})
    entries.sort(key=lambda e: e["path"].encode("utf-8"))
    return {"manifest_schema": MANIFEST_SCHEMA, "digest_algorithm": DIGEST_ALGORITHM, "entries": entries}


def manifest_sha256(manifest: dict[str, Any]) -> str:
    """sha256(JCS(manifest)) as lowercase hex."""
    return hashlib.sha256(canonicalize(manifest)).hexdigest()
