"""Native rule engine (ST-007; RULES.md; ADR-027, ADR-028, ADR-029).

Rules are JSON objects shipped inside this package and loaded with
importlib.resources; nothing is ever loaded from the target, the working
directory, the environment or the network. Every rule's digest must match the
append-only lock, so a behavior change needs a version bump.

Target content is matched as text. It is never executed, rendered, resolved or
interpreted, and it is never copied into evidence: rationales are filled from
tool-computed values only, escaped with ascii().
"""

from __future__ import annotations

import hashlib
import json
import string
import unicodedata
from dataclasses import dataclass
from importlib import resources
from typing import Any

from ..canonical import canonicalize
from ..checks.model import CheckContext, CheckIncomplete, make_evidence, safe_ref
from .api import Env, Hit, InnerRule, RulesetError
from .functions import stt004, stt007, stt012, stt021, stt024
from .matchers import AnyOf, CodepointSet, LiteralAny, TokenSequence
from .text import FILE_KINDS, REGIONS, TextView, build_views

SCHEMA_VERSION = "skilltrust.rule/0.1"
CATEGORIES = ("STT-004", "STT-007", "STT-012", "STT-018", "STT-021", "STT-024")
FAMILY = "native-static"
SIGNAL_NATURE = {
    "format_anomaly": "anomaly",
    "declared_capability": "capability",
    "risky_behavior": "suspicious_intent",
    "threat_indicator": "suspicious_intent",
}
SEVERITIES = ("informative", "low", "medium", "high", "critical")
MAX_RULES = 512
MAX_MATCHES_PER_FILE = 20
MAX_EVIDENCE_PER_CHECK = 2000
MAX_RATIONALE = 2000
FUNCTION_MODULES = {"stt004": stt004, "stt007": stt007, "stt012": stt012, "stt021": stt021, "stt024": stt024}
_ID_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789._-")
_FRONTMATTER_PREDICATES = ("present", "equals", "contains_token", "any_of")


@dataclass(frozen=True, slots=True)
class FrontmatterKey:
    key: str
    predicate: str
    values: frozenset[str]


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    version: str
    threat_id: str
    signal: str
    nature: str
    default_severity: str
    by_region: dict[str, str]
    file_kinds: frozenset[str]
    regions: frozenset[str]
    kind: str  # line, file, package, frontmatter
    impl: Any
    max_matches: int
    template: str
    digest: str


@dataclass(frozen=True, slots=True)
class Ruleset:
    rules: tuple[Rule, ...]
    digest: str
    inner: tuple[InnerRule, ...]

    def for_threat(self, threat_id: str) -> tuple[Rule, ...]:
        return tuple(r for r in self.rules if r.threat_id == threat_id)


# --- loading -------------------------------------------------------------------

def _package_bytes(*parts: str) -> bytes:
    node = resources.files("skilltrust.rules")
    for part in parts:
        node = node.joinpath(part)
    return node.read_bytes()


def _module_sha256(module: str) -> str:
    return hashlib.sha256(resources.files("skilltrust.rules.functions").joinpath(f"{module}.py").read_bytes()).hexdigest()


def _require(cond: bool, rule_id: str, what: str) -> None:
    if not cond:
        raise RulesetError(f"rule {rule_id}: {what}")


def _build_matcher(spec: Any, rule_id: str, modules: set[str], nested: bool = False) -> tuple[str, Any]:
    _require(isinstance(spec, dict), rule_id, "matcher must be an object")
    kind = spec.get("type")
    if kind == "literal_any":
        return "line", LiteralAny(spec)
    if kind == "token_sequence":
        return "line", TokenSequence(spec)
    if kind == "codepoint_set":
        return "line", CodepointSet(spec)
    if kind == "any_of":
        def build(sub, nested=True):
            sub_kind, impl = _build_matcher(sub, rule_id, modules, nested=True)
            _require(sub_kind == "line", rule_id, "any_of accepts line matchers only")
            return impl
        return "line", AnyOf(spec, build)
    if kind == "frontmatter_key" and not nested:
        key, predicate, values = spec.get("key"), spec.get("predicate"), spec.get("values", [])
        _require(isinstance(key, str) and key and predicate in _FRONTMATTER_PREDICATES, rule_id, "bad frontmatter_key")
        _require(isinstance(values, list) and len(values) <= 64 and all(isinstance(v, str) for v in values),
                 rule_id, "bad frontmatter values")
        return "frontmatter", FrontmatterKey(key, predicate, frozenset(_normalize_item(v) for v in values))
    if kind == "function":
        name, params = spec.get("name"), spec.get("params", {})
        _require(isinstance(name, str) and name.count(".") == 1 and isinstance(params, dict), rule_id, "bad function")
        module, func = name.split(".")
        _require(module in FUNCTION_MODULES and func in FUNCTION_MODULES[module].FUNCTIONS, rule_id, "unknown function")
        fn = FUNCTION_MODULES[module].FUNCTIONS[func]
        _require(not nested or fn.kind == "line", rule_id, "nested function must be a line function")
        modules.add(module)
        return fn.kind, fn.factory(params)
    raise RulesetError(f"rule {rule_id}: unknown matcher type {kind!r}")


def _check_template(template: Any, rule_id: str) -> str:
    _require(isinstance(template, str) and template and template.isascii() and len(template) <= 500,
             rule_id, "rationale_template must be short ASCII")
    for _literal, field_name, spec, conversion in string.Formatter().parse(template):
        if field_name is None:
            continue
        _require(field_name.isidentifier() and not spec and conversion is None, rule_id, "unsafe template field")
    return template


def rule_digest(raw: dict[str, Any], modules: set[str]) -> str:
    if not modules:
        return hashlib.sha256(canonicalize(raw)).hexdigest()
    impl = {m: _module_sha256(m) for m in sorted(modules)}
    return hashlib.sha256(canonicalize({"rule": raw, "impl_sha256": impl})).hexdigest()


def _parse_rule(raw: Any) -> Rule:
    _require(isinstance(raw, dict), "?", "rule must be an object")
    rule_id = raw.get("id")
    _require(isinstance(rule_id, str) and 3 <= len(rule_id) <= 128 and set(rule_id) <= _ID_CHARS
             and rule_id.startswith("skilltrust.stt"), str(rule_id)[:64], "invalid id")
    version = raw.get("version")
    parts = version.split(".") if isinstance(version, str) else []
    _require(len(parts) == 3 and all(p.isdigit() for p in parts), rule_id, "version must be semantic")
    threat = raw.get("threat_id")
    _require(threat in CATEGORIES and rule_id.startswith(f"skilltrust.{threat.lower().replace('-', '')}."),
             rule_id, "threat_id must match the id prefix")
    signal = raw.get("signal")
    _require(signal in SIGNAL_NATURE and raw.get("nature") == SIGNAL_NATURE[signal], rule_id, "signal/nature mismatch")
    severity = raw.get("severity", {})
    _require(isinstance(severity, dict) and severity.get("default") in SEVERITIES, rule_id, "bad severity")
    by_region = severity.get("by_region", {})
    _require(isinstance(by_region, dict) and all(k in REGIONS and v in SEVERITIES for k, v in by_region.items()),
             rule_id, "bad by_region")
    scope = raw.get("scope", {})
    kinds, regions = scope.get("file_kinds"), scope.get("regions", [])
    _require(isinstance(kinds, list) and kinds and set(kinds) <= set(FILE_KINDS), rule_id, "bad file_kinds")
    _require(isinstance(regions, list) and set(regions) <= set(REGIONS), rule_id, "bad regions")
    limit = raw.get("limits", {}).get("max_matches_per_file", MAX_MATCHES_PER_FILE)
    _require(isinstance(limit, int) and not isinstance(limit, bool) and 1 <= limit <= MAX_MATCHES_PER_FILE,
             rule_id, "max_matches_per_file must be 1..20")
    for text_field in ("title", "description", "false_positive_notes"):
        _require(isinstance(raw.get(text_field), str) and raw[text_field], rule_id, f"missing {text_field}")
    modules: set[str] = set()
    try:
        kind, impl = _build_matcher(raw.get("matcher"), rule_id, modules)
    except RulesetError:
        raise
    except (ValueError, TypeError) as exc:
        raise RulesetError(f"rule {rule_id}: {exc}") from None
    if kind == "package":
        _require(kinds == ["package"], rule_id, "package functions use file_kinds ['package']")
    else:
        _require("package" not in kinds and regions, rule_id, "text rules need regions")
    return Rule(
        id=rule_id,
        version=version,
        threat_id=threat,
        signal=signal,
        nature=raw["nature"],
        default_severity=severity["default"],
        by_region=dict(by_region),
        file_kinds=frozenset(kinds),
        regions=frozenset(regions),
        kind=kind,
        impl=impl,
        max_matches=limit,
        template=_check_template(raw.get("rationale_template"), rule_id),
        digest=rule_digest(raw, modules),
    )


def ruleset_digest(rules: tuple[Rule, ...]) -> str:
    return hashlib.sha256(canonicalize([[r.id, r.version, r.digest] for r in rules])).hexdigest()


def parse_rules(documents: list[Any]) -> tuple[Rule, ...]:
    rules: list[Rule] = []
    for doc in documents:
        if not isinstance(doc, dict) or doc.get("schema_version") != SCHEMA_VERSION or not isinstance(doc.get("rules"), list):
            raise RulesetError("rule file must declare schema_version and a rules list")
        rules.extend(_parse_rule(raw) for raw in doc["rules"])
    if len(rules) > MAX_RULES:
        raise RulesetError("too many rules")
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise RulesetError("duplicate rule id")
    return tuple(sorted(rules, key=lambda r: r.id))


def load_documents() -> list[Any]:
    docs = []
    for threat in CATEGORIES:
        name = threat.lower().replace("-", "") + ".json"
        docs.append(json.loads(_package_bytes("native", name).decode("utf-8")))
    return docs


def load_lock() -> dict[str, Any]:
    return json.loads(_package_bytes("lock.json").decode("utf-8"))


def verify_lock(rules: tuple[Rule, ...], lock: dict[str, Any]) -> str:
    locked = lock.get("rules", {})
    for r in rules:
        key = f"{r.id}@{r.version}"
        if key not in locked:
            raise RulesetError(f"rule {r.id}@{r.version} is not in the lock (run scripts/update_rule_lock.py)")
        if locked[key] != r.digest:
            raise RulesetError(f"rule {r.id} changed without a version bump")
    digest = ruleset_digest(rules)
    if lock.get("ruleset_digest") != digest:
        raise RulesetError("ruleset digest does not match the lock")
    return digest


def build_ruleset(rules: tuple[Rule, ...], digest: str) -> Ruleset:
    inner = tuple(InnerRule(r.id, r.threat_id, r.signal, r.impl) for r in rules if r.kind == "line")
    return Ruleset(rules, digest, inner)


_RULESET: Ruleset | None = None


def get_ruleset() -> Ruleset:
    global _RULESET
    if _RULESET is None:
        rules = parse_rules(load_documents())
        _RULESET = build_ruleset(rules, verify_lock(rules, load_lock()))
    return _RULESET


# --- execution -----------------------------------------------------------------

_VIEW_CACHE: list[Any] = [None, None]  # (snapshot, views): one scan at a time


def views_for(ctx: CheckContext) -> list[TextView]:
    if _VIEW_CACHE[0] is not ctx.snapshot:
        raw_path = ctx.skill_md_file.path if ctx.skill_md_file is not None else None
        _VIEW_CACHE[1] = build_views(ctx.snapshot, ctx.skill_md, raw_path)
        _VIEW_CACHE[0] = ctx.snapshot
    return _VIEW_CACHE[1]


def _normalize_item(item: str) -> str:
    return "".join(item.casefold().split())


def split_tool_list(value: str) -> list[str]:
    """Split an allowed-tools string on commas or spaces outside parentheses."""
    items, current, depth = [], [], 0
    for ch in value:
        if ch == "(":
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
        if depth == 0 and (ch == "," or ch.isspace()):
            if current:
                items.append("".join(current))
                current = []
            continue
        current.append(ch)
    if current:
        items.append("".join(current))
    return items


def _frontmatter_hits(rule: Rule, ctx: CheckContext, views: list[TextView]) -> list[Hit]:
    doc = ctx.skill_md
    spec: FrontmatterKey = rule.impl
    if doc is None or spec.key not in doc.frontmatter:
        return []
    value = doc.frontmatter[spec.key]
    if isinstance(value, str):
        items = split_tool_list(value)
    elif isinstance(value, list):
        items = [v for v in value if isinstance(v, str)]
    else:
        items = []
    norm = [_normalize_item(i) for i in items]
    if spec.predicate == "present":
        ok = True
    elif spec.predicate == "equals":
        ok = isinstance(value, str) and _normalize_item(value) in spec.values
    elif spec.predicate == "contains_token":
        ok = any(v in item for item in norm for v in spec.values)
    else:
        ok = any(item in spec.values for item in norm)
    if not ok:
        return []
    view = next((v for v in views if v.kind == "skill_md"), None)
    if view is None:
        return []
    line = doc.frontmatter_start_line
    for no in range(doc.frontmatter_start_line, doc.frontmatter_end_line):
        if view.lines[no - 1].startswith(spec.key + ":"):
            line = no
            break
    return [Hit(view.path, view.sha256, (line, line), "frontmatter", {})]


def _hits(rule: Rule, ctx: CheckContext, views: list[TextView], env: Env) -> list[Hit]:
    if rule.kind == "package":
        return list(rule.impl(ctx, env))
    if rule.kind == "frontmatter":
        return _frontmatter_hits(rule, ctx, views)
    hits: list[Hit] = []
    for view in views:
        if view.kind not in rule.file_kinds:
            continue
        if rule.kind == "file":
            hits.extend(rule.impl(view, env, rule.regions))
            continue
        for line in view.logical:
            if line.region in rule.regions:
                values = rule.impl.match(line)
                if values is not None:
                    hits.append(Hit(view.path, view.sha256, (line.start, line.end), line.region, values))
    return hits


def _hit_key(hit: Hit) -> tuple:
    return (
        (hit.path or "").encode("utf-8"),
        hit.span or (0, 0),
        hit.region,
        canonicalize(hit.values),
    )


def _rationale(rule: Rule, hit: Hit) -> str:
    values: dict[str, Any] = {}
    for key, value in hit.values.items():
        values[key] = value if isinstance(value, int) and not isinstance(value, bool) else safe_ref(str(value))
    if hit.span is not None:
        values.setdefault("line", hit.span[0])
    text = rule.template.format_map(values)
    return text if len(text) <= MAX_RATIONALE else text[: MAX_RATIONALE - 3] + "..."


def evidence_for(rule: Rule, hit: Hit) -> dict[str, Any]:
    return make_evidence(
        file_sha256=hit.sha256,
        path=None if hit.path is None else unicodedata.normalize("NFC", hit.path),
        span=hit.span,
        rule_id=rule.id,
        threat_id=rule.threat_id,
        family=FAMILY,
        nature=rule.nature,
        severity=rule.by_region.get(hit.region, rule.default_severity),
        rationale=_rationale(rule, hit),
        rule_digest=rule.digest,
    )


@dataclass(frozen=True, slots=True)
class CategoryResult:
    evidence: tuple[dict[str, Any], ...]
    rule_count: int
    dropped: int


def run_category(ctx: CheckContext, threat_id: str, ruleset: Ruleset | None = None) -> CategoryResult:
    if ctx.snapshot is None or ctx.manifest is None:
        raise CheckIncomplete("stage_unavailable")
    ruleset = ruleset or get_ruleset()
    views = views_for(ctx)
    env = Env(ruleset.inner)
    evidence: list[dict[str, Any]] = []
    dropped = 0
    rules = ruleset.for_threat(threat_id)
    for rule in rules:
        per_file: dict[str | None, int] = {}
        for hit in sorted(_hits(rule, ctx, views, env), key=_hit_key):
            seen = per_file.get(hit.path, 0)
            if seen >= rule.max_matches:
                dropped += 1
                continue
            per_file[hit.path] = seen + 1
            evidence.append(evidence_for(rule, hit))
            if len(evidence) > MAX_EVIDENCE_PER_CHECK:
                raise CheckIncomplete("evidence_limit")
    return CategoryResult(tuple(evidence), len(rules), dropped)
