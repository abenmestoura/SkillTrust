"""Append new native rule versions to the lock (ADR-029).

The lock is append-only: an existing `id@version` entry is never changed.
If a rule's digest differs from its locked entry, bump the rule's version.
Run from the repository root: python scripts/update_rule_lock.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from skilltrust.rules.engine import load_documents, parse_rules, ruleset_digest  # noqa: E402

LOCK = ROOT / "src" / "skilltrust" / "rules" / "lock.json"


def main() -> int:
    rules = parse_rules(load_documents())
    lock = json.loads(LOCK.read_text(encoding="utf-8")) if LOCK.exists() else {"lock_version": 1, "rules": {}}
    changed = [f"{r.id}@{r.version}" for r in rules if lock["rules"].get(f"{r.id}@{r.version}", r.digest) != r.digest]
    if changed:
        print("Digest changed without a version bump:", ", ".join(changed), file=sys.stderr)
        return 1
    added = 0
    for r in rules:
        key = f"{r.id}@{r.version}"
        if key not in lock["rules"]:
            lock["rules"][key] = r.digest
            added += 1
    lock["rules"] = dict(sorted(lock["rules"].items()))
    lock["ruleset_digest"] = ruleset_digest(rules)
    LOCK.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(f"{added} entr(y/ies) added; ruleset digest {lock['ruleset_digest']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
