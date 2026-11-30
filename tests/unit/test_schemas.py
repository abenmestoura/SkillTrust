"""ST-001: schema definitions and fixture validation.

Covers: meta-schema validity, $id/$ref resolution, valid and invalid cases
(each invalid case must fail for its declared keyword), integer-only payloads
(ADR-011) and taxonomy consistency (ADR-007).
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_DIR = ROOT / "schemas"
CASES_DIR = ROOT / "tests" / "schema_cases"
TAXONOMY = ROOT / "taxonomy" / "threats.json"
ID_BASE = "https://schemas.skilltrust.invalid/v0.2/"


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


SCHEMAS = {p.name: _load(p) for p in sorted(SCHEMA_DIR.glob("*.schema.json"))}
REGISTRY = Registry().with_resources(
    (s["$id"], Resource.from_contents(s)) for s in SCHEMAS.values()
)
CASE_FILES = sorted(CASES_DIR.glob("*.cases.json"))


def _validator(schema_name: str) -> Draft202012Validator:
    return Draft202012Validator(SCHEMAS[schema_name], registry=REGISTRY)


def _apply(instance, patch):
    doc = copy.deepcopy(instance)
    for op, pointer, *value in patch:
        parts = [p.replace("~1", "/").replace("~0", "~") for p in pointer.split("/")[1:]]
        parent = doc
        for part in parts[:-1]:
            parent = parent[int(part)] if isinstance(parent, list) else parent[part]
        last = parts[-1]
        key = int(last) if isinstance(parent, list) else last
        if op == "set":
            parent[key] = value[0]
        elif op == "del":
            del parent[key]
        else:  # pragma: no cover - malformed case file
            raise ValueError(op)
    return doc


def _keywords(errors):
    found = set()
    for err in errors:
        found.add(err.validator)
        found |= _keywords(err.context)
    return found


def _cases(kind):
    for path in CASE_FILES:
        data = _load(path)
        for i, case in enumerate(data[kind]):
            yield pytest.param(data, case, id=f"{path.stem}-{kind}-{i}-{case['description']}")


# --- schema documents -------------------------------------------------------

def test_expected_schema_set():
    assert set(SCHEMAS) == {
        "common.schema.json", "evidence.schema.json", "finding.schema.json",
        "check.schema.json", "manifest.schema.json", "policy.schema.json",
        "report.schema.json", "rule.schema.json",
    }


@pytest.mark.parametrize("name", sorted(SCHEMAS))
def test_schema_is_valid_draft_2020_12(name):
    schema = SCHEMAS[name]
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    Draft202012Validator.check_schema(schema)


@pytest.mark.parametrize("name", sorted(SCHEMAS))
def test_schema_id_matches_filename(name):
    assert SCHEMAS[name]["$id"] == ID_BASE + name


def _walk(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v)


@pytest.mark.parametrize("name", sorted(SCHEMAS))
def test_all_refs_resolve(name):
    resolver = REGISTRY.resolver(base_uri=SCHEMAS[name]["$id"])
    refs = [n["$ref"] for n in _walk(SCHEMAS[name]) if "$ref" in n]
    for ref in refs:
        resolver.lookup(ref)  # raises if unresolvable


@pytest.mark.parametrize("name", sorted(SCHEMAS))
def test_no_floats_in_schemas(name):
    """ADR-011: reproducible payloads never use JSON 'number'."""
    for node in _walk(SCHEMAS[name]):
        t = node.get("type")
        types = t if isinstance(t, list) else [t]
        assert "number" not in types, f"'number' type in {name}"


@pytest.mark.parametrize("name", sorted(SCHEMAS))
def test_patterns_reject_trailing_newline(name):
    """Python re.search lets '$' match before '\\n'; every anchored pattern must guard it."""
    for node in _walk(SCHEMAS[name]):
        pattern = node.get("pattern")
        if pattern is None:
            continue
        allows_newline_char = name == "common.schema.json" and pattern.startswith("^[^\\u0000-\\u0008")
        if allows_newline_char:
            continue  # safe_text intentionally permits LF
        has_guard = pattern.startswith("^(?!.*\\n)")
        bounded = node.get("maxLength") is not None and node.get("minLength") == node.get("maxLength")
        assert has_guard or bounded, f"unguarded pattern {pattern!r} in {name}"


# --- cases --------------------------------------------------------------------

def test_case_files_cover_every_non_common_schema():
    covered = {_load(p)["schema"] for p in CASE_FILES}
    assert covered == set(SCHEMAS) - {"common.schema.json"}


@pytest.mark.parametrize("data,case", list(_cases("valid")))
def test_valid_case(data, case):
    errors = list(_validator(data["schema"]).iter_errors(case["instance"]))
    assert not errors, [e.message for e in errors]


@pytest.mark.parametrize("data,case", list(_cases("invalid")))
def test_invalid_case_fails_for_declared_reason(data, case):
    base = data["valid"][case["base"]]["instance"]
    instance = _apply(base, case["patch"])
    assert instance != base, "patch did not change the instance"
    errors = list(_validator(data["schema"]).iter_errors(instance))
    assert errors, "instance unexpectedly valid"
    assert case["expect"] in _keywords(errors), (
        f"expected keyword {case['expect']!r}, got {sorted(_keywords(errors))}"
    )


def test_no_floats_in_valid_cases():
    for path in CASE_FILES:
        for case in _load(path)["valid"]:
            stack = [case["instance"]]
            while stack:
                node = stack.pop()
                assert not isinstance(node, float), f"float in {path.name}: {case['description']}"
                if isinstance(node, dict):
                    stack.extend(node.values())
                elif isinstance(node, list):
                    stack.extend(node)


# --- taxonomy -----------------------------------------------------------------

def test_taxonomy_ids_are_unique_sorted_and_well_formed():
    cats = _load(TAXONOMY)["categories"]
    ids = [c["id"] for c in cats]
    assert ids == sorted(set(ids))
    pattern = re.compile(SCHEMAS["common.schema.json"]["$defs"]["threat_id"]["pattern"])
    assert all(pattern.search(i) for i in ids)
    assert all(c["static_detectability"] in {"none", "low", "medium", "high"} for c in cats)


def test_taxonomy_is_documented():
    doc = (ROOT / "TAXONOMY.md").read_text(encoding="utf-8")
    for cat in _load(TAXONOMY)["categories"]:
        assert f"| {cat['id']} | {cat['name']} |" in doc


def test_valid_cases_reference_known_threats():
    known = {c["id"] for c in _load(TAXONOMY)["categories"]}
    for path in CASE_FILES:
        for valid in _load(path)["valid"]:
            for tid in re.findall(r"STT-[0-9]{3}", json.dumps(valid["instance"])):
                assert tid in known, f"{tid} in {path.name} not in taxonomy"
