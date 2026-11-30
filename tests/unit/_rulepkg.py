"""Build in-memory skill packages for native rule tests (ADR-017).

No SKILL.md file is committed: the canonical name is assembled here and the
package exists only in memory. Hostile strings in tests are inert, use
`.invalid` or made-up hosts, and AV-sensitive strings are split.
"""

import base64
import hashlib

from skilltrust.checks import prepare_context
from skilltrust.intake import Signal, Snapshot, SnapshotFile
from skilltrust.rules.engine import CATEGORIES, run_category

SKILL = "SKILL" + ".md"


def skill_md(body="# Demo\n", fm=""):
    return ("---\nname: demo\ndescription: Demo skill.\n" + fm + "---\n" + body).encode("utf-8")


def snapshot(files, signals=()):
    entries = []
    for path, data in files.items():
        raw = data.encode("utf-8") if isinstance(data, str) else data
        entries.append(SnapshotFile(path, raw, hashlib.sha256(raw).hexdigest()))
    entries.sort(key=lambda f: f.path.encode("utf-8"))
    return Snapshot("zip", tuple(entries), tuple(Signal(c, p) for c, p in signals))


def package(body="# Demo\n", fm="", files=None, signals=()):
    all_files = {SKILL: skill_md(body, fm)}
    all_files.update(files or {})
    snap = snapshot(all_files, signals)
    return prepare_context(lambda: snap)


def evidence(ctx, threats=CATEGORIES):
    out = []
    for threat in threats:
        out.extend(run_category(ctx, threat).evidence)
    return out


def rule_ids(ctx):
    return {e["source"]["rule_id"] for e in evidence(ctx)}


def tag(text):
    return "".join(chr(0xE0000 + ord(c)) for c in text)


def b64(text_or_bytes):
    raw = text_or_bytes.encode("utf-8") if isinstance(text_or_bytes, str) else text_or_bytes
    return base64.b64encode(raw).decode("ascii")
