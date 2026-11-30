"""Policy loading and validation (ST-009; ALGORITHM.md section 1; policy.schema.json).

The runtime has no JSON Schema dependency (ADR-009), so the schema's rules are
re-checked here by hand; tests keep both in agreement. An invalid policy is a
usage error (exit 2, ADR-016).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from importlib import resources
from typing import Any

from ..canonical import canonicalize
from ..checks.model import PolicyError
from ..taxonomy import TAXONOMY_VERSION

SEVERITY_RANK = {"informative": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
POLICY_KEYS = frozenset({
    "policy_schema", "policy_id", "policy_version", "taxonomy_version", "review_min_severity",
    "block_confirmed_min_severity", "block_rules", "required_checks", "rule_classes", "limits",
})
LIMIT_KEYS = frozenset({
    "max_files", "max_file_bytes", "max_total_bytes", "max_compression_ratio", "max_path_bytes", "max_depth",
    "max_wall_ms",
})
_ID_FIRST = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
_ID_REST = _ID_FIRST | frozenset("._:/@+-")
_VERSION_REST = _ID_FIRST | frozenset(".+_-")


def is_identifier(value: Any) -> bool:
    return (isinstance(value, str) and 1 <= len(value) <= 256 and value[0] in _ID_FIRST
            and all(c in _ID_REST for c in value))


def _is_version(value: Any) -> bool:
    return (isinstance(value, str) and 1 <= len(value) <= 64 and value[0] in _ID_FIRST
            and all(c in _VERSION_REST for c in value))


def _is_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


@dataclass(frozen=True, slots=True)
class Policy:
    id: str
    version: str
    sha256: str
    review_min_severity: str
    block_confirmed_min_severity: str
    block_rules: frozenset[str]
    required_checks: tuple[str, ...]
    rule_classes: dict[str, str]
    limits: dict[str, int]
    raw: dict[str, Any]


def load_policy(raw: Any) -> Policy:
    if not isinstance(raw, dict) or set(raw) != POLICY_KEYS:
        raise PolicyError("policy_fields")
    if raw["policy_schema"] != "0.2":
        raise PolicyError("policy_schema")
    if not is_identifier(raw["policy_id"]) or not _is_version(raw["policy_version"]):
        raise PolicyError("policy_identity")
    if raw["taxonomy_version"] != TAXONOMY_VERSION:
        raise PolicyError("taxonomy_version", f"policy {ascii(raw['taxonomy_version'])}, tool {TAXONOMY_VERSION}")
    for key in ("review_min_severity", "block_confirmed_min_severity"):
        if raw[key] not in SEVERITY_RANK:
            raise PolicyError("severity", key)
    for key in ("block_rules", "required_checks"):
        items = raw[key]
        if not isinstance(items, list) or len(set(items)) != len(items) or not all(is_identifier(i) for i in items):
            raise PolicyError("identifier_list", key)
    if not raw["required_checks"]:
        raise PolicyError("no_required_checks")  # P6
    classes = raw["rule_classes"]
    if not isinstance(classes, dict) or not all(is_identifier(k) and is_identifier(v) for k, v in classes.items()):
        raise PolicyError("rule_classes")
    limits = raw["limits"]
    if not isinstance(limits, dict) or set(limits) != LIMIT_KEYS or not all(_is_count(v) for v in limits.values()):
        raise PolicyError("limits")
    if limits["max_path_bytes"] > 1024:
        raise PolicyError("limits", "max_path_bytes")
    try:
        digest = hashlib.sha256(canonicalize(raw)).hexdigest()
    except (TypeError, ValueError):
        raise PolicyError("policy_not_canonical") from None
    return Policy(
        id=raw["policy_id"],
        version=raw["policy_version"],
        sha256=digest,
        review_min_severity=raw["review_min_severity"],
        block_confirmed_min_severity=raw["block_confirmed_min_severity"],
        block_rules=frozenset(raw["block_rules"]),
        required_checks=tuple(sorted(raw["required_checks"])),
        rule_classes=dict(classes),
        limits=dict(limits),
        raw=raw,
    )


def default_policy() -> Policy:
    data = resources.files("skilltrust.stea").joinpath("default_policy.json").read_bytes()
    return load_policy(json.loads(data.decode("utf-8")))
