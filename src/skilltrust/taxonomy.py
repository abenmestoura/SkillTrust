"""Threat category ids known to this tool version (taxonomy v0.2).

Kept in sync with `taxonomy/threats.json` by tests/unit/test_evidence_normalize.py.
"""

TAXONOMY_VERSION = "0.2"
THREAT_IDS = frozenset(f"STT-{n:03d}" for n in range(1, 25))
