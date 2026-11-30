"""STT-024 content-level ambiguity rule functions (ST-007; RULES.md section 6).

Intake and parse failures are reported by the structural checks (ST-006).
These functions report signals that intake accepted.
"""

from __future__ import annotations

import unicodedata
from typing import Any

from ..api import Env, Function, Hit
from ..text import TEXT_PATH_EXT, extension, sorted_files

_SIGNALS = frozenset({"nested_archive", "hardlink", "non_nfc_name"})


def binary_in_text_path(_params: dict[str, Any]):
    def run(ctx, _env: Env) -> list[Hit]:
        hits = []
        for f in sorted_files(ctx.snapshot):
            if extension(f.path) not in TEXT_PATH_EXT or not f.data:
                continue
            if b"\x00" in f.data:
                reason = "nul_bytes"
            else:
                try:
                    f.data.decode("utf-8")
                    continue
                except UnicodeDecodeError:
                    reason = "invalid_utf8"
            hits.append(Hit(unicodedata.normalize("NFC", f.path), f.sha256, None, "file", {"reason": reason}))
        return hits

    return run


def intake_signal(params: dict[str, Any]):
    code = params.get("signal")
    if code not in _SIGNALS:
        raise ValueError("unknown intake signal")

    def run(ctx, _env: Env) -> list[Hit]:
        by_path = {f.path: f for f in ctx.snapshot.files}
        hits = []
        for signal in ctx.signals:
            if signal.code != code:
                continue
            f = by_path.get(signal.path)
            if f is None:
                continue
            hits.append(Hit(unicodedata.normalize("NFC", f.path), f.sha256, None, "file", {}))
        return hits

    return run


FUNCTIONS = {
    "binary_in_text_path": Function("package", binary_in_text_path),
    "intake_signal": Function("package", intake_signal),
}
