"""Check planner and explicit failure states (ST-006; ALGORITHM.md sections 3 and 5; P1, P2, P9).

Packages are built in memory or in tmp_path; no SKILL.md file is committed
(ADR-017). The file is written under its canonical name only inside tmp_path.
"""

import hashlib
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from skilltrust.canonical import canonicalize
from skilltrust.checks import (
    CHECK_INTAKE,
    CHECK_SKILL_MD,
    STAGE_SKILL_MD,
    CheckContext,
    CheckOutcome,
    CheckSpec,
    NaRule,
    PolicyError,
    make_evidence,
    prepare_context,
    run_checks,
)
from skilltrust.intake import IntakeError, IntakeUsageError, Snapshot, intake_directory, intake_zip_bytes

from _zipbuild import Entry, build

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in (ROOT / "schemas").glob("*.schema.json")}
REGISTRY = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in SCHEMAS.values())
NAME = "SKILL" + ".md"  # assembled to keep the canonical name out of the source tree
GOOD = b"---\nname: demo\ndescription: Formats tables.\n---\n# Demo\n"
REQUIRED = (CHECK_INTAKE, CHECK_SKILL_MD)


def validate(result):
    for check in result.checks:
        Draft202012Validator(SCHEMAS["check.schema.json"], registry=REGISTRY).validate(check)
    for ev in result.evidence:
        Draft202012Validator(SCHEMAS["evidence.schema.json"], registry=REGISTRY).validate(ev)


def by_id(result):
    return {c["id"]: c for c in result.checks}


def zip_ctx(*entries, **kw):
    data = build(list(entries), **kw)
    return prepare_context(lambda: intake_zip_bytes(data))


def good_ctx(extra=()):
    return zip_ctx(Entry(NAME, GOOD), *extra)


# --- extra checks used by the tests -----------------------------------------

def _ev(threat="STT-004"):
    return make_evidence(file_sha256=hashlib.sha256(GOOD).hexdigest(), path=NAME, span=(1, 1), rule_id="t.rule",
                         threat_id=threat,
                         family="test", nature="capability", severity="low", rationale="Test evidence.")


def spec(id_, run, threats=("STT-004",), requires=(STAGE_SKILL_MD,), na_rules=()):
    return CheckSpec(id=id_, threat_ids=threats, run=run, requires=requires, na_rules=na_rules)


def passes(_ctx):
    return CheckOutcome("PASS", "Nothing observed.")


def finds(_ctx):
    return CheckOutcome("FINDING", "Observed.", (_ev(),))


# --- nominal ----------------------------------------------------------------

def test_valid_package_passes_structural_checks():
    result = run_checks(good_ctx(), REQUIRED)
    validate(result)
    checks = by_id(result)
    assert checks[CHECK_INTAKE]["status"] == "PASS"
    assert checks[CHECK_SKILL_MD]["status"] == "PASS"
    assert {c["id"] for c in result.checks if c["required"]} == set(REQUIRED)
    assert {c["status"] for c in result.checks} == {"PASS"}  # native checks included
    assert result.evidence == ()


def test_directory_package(tmp_path):
    (tmp_path / NAME).write_bytes(GOOD)
    result = run_checks(prepare_context(lambda: intake_directory(tmp_path)), REQUIRED)
    assert {c["status"] for c in result.checks} == {"PASS"}


def test_required_flag_follows_policy():
    result = run_checks(good_ctx(), [CHECK_INTAKE])
    assert by_id(result)[CHECK_SKILL_MD]["required"] is False


# --- target-induced failures (P9) -------------------------------------------

def test_intake_failure_yields_package_level_stt024_and_dependent_errors():
    ctx = zip_ctx(Entry(NAME, GOOD), after_eocd=b"JUNK")
    result = run_checks(ctx, REQUIRED, [spec("t.rule", passes)])
    validate(result)
    checks = by_id(result)
    assert checks[CHECK_INTAKE]["status"] == "FINDING"
    assert checks[CHECK_SKILL_MD]["status"] == "ERROR"
    assert checks["t.rule"]["status"] == "ERROR"
    (ev,) = result.evidence
    assert (ev["threat_id"], ev["severity"], ev["status"]) == ("STT-024", "high", "suspected")
    assert (ev["file_sha256"], ev["path"], ev["span"]) == (None, None, None)
    assert ev["source"]["rule_id"] == "intake.trailing_data"


def test_hostile_path_is_escaped_in_rationale():
    ctx = zip_ctx(Entry("evil‮gpj.md"))
    result = run_checks(ctx, REQUIRED)
    validate(result)  # safe_text forbids bidi controls
    (ev,) = result.evidence
    assert ev["rationale"].isascii()
    assert "\\u202e" in ev["rationale"]


def test_empty_package_is_a_manifest_failure():
    ctx = prepare_context(lambda: Snapshot("zip", (), ()))
    result = run_checks(ctx, REQUIRED)
    validate(result)
    assert by_id(result)[CHECK_INTAKE]["status"] == "FINDING"
    assert result.evidence[0]["source"]["rule_id"] == "manifest.empty_package"
    assert by_id(result)[CHECK_SKILL_MD]["status"] == "ERROR"


def test_missing_skill_md_is_package_level():
    result = run_checks(zip_ctx(Entry("README.md", b"x")), REQUIRED, [spec("t.rule", passes)])
    validate(result)
    checks = by_id(result)
    assert checks[CHECK_INTAKE]["status"] == "PASS"
    assert checks[CHECK_SKILL_MD]["status"] == "FINDING"
    assert checks["t.rule"]["status"] == "ERROR"
    (ev,) = result.evidence
    assert ev["source"]["rule_id"] == "skill_md.missing_skill_md"
    assert ev["path"] is None


def test_parse_failure_is_anchored_on_the_file_and_line():
    bad = b"---\nname: a\nname: b\ndescription: c\n---\n"
    result = run_checks(zip_ctx(Entry(NAME, bad)), REQUIRED)
    validate(result)
    (ev,) = result.evidence
    assert ev["path"] == NAME
    assert ev["span"] == {"start_line": 3, "end_line": 3}
    assert ev["source"]["rule_id"] == "skill_md.frontmatter_duplicate_key"
    assert ev["file_sha256"] == hashlib.sha256(bad).hexdigest()


def test_environment_failure_is_error_not_finding():
    def load():
        raise IntakeError("io_error", detail="PermissionError")

    result = run_checks(prepare_context(load), REQUIRED)
    validate(result)
    checks = by_id(result)
    assert checks[CHECK_INTAKE]["status"] == "ERROR"
    assert "io_error" in checks[CHECK_INTAKE]["reason"]
    assert checks[CHECK_SKILL_MD]["status"] == "ERROR"
    assert result.evidence == ()


def test_usage_errors_are_raised():
    def load():
        raise IntakeUsageError("root_not_found")

    with pytest.raises(IntakeUsageError):
        prepare_context(load)


# --- executor failures are explicit (fail closed) ---------------------------

def _raises(_ctx):
    raise RuntimeError("boom with target text ‮")


@pytest.mark.parametrize(
    ("run", "fragment"),
    [
        (_raises, "raised RuntimeError"),
        (lambda c: CheckOutcome("NOT_APPLICABLE", "x"), "reserved to the planner"),
        (lambda c: CheckOutcome("SKIPPED", "x"), "reserved to the planner"),
        (lambda c: CheckOutcome("FINDING", "x"), "FINDING without evidence"),
        (lambda c: CheckOutcome("PASS", "x", (_ev(),)), "PASS with evidence"),
        (lambda c: CheckOutcome("FINDING", "x", (_ev("STT-001"),)), "outside its declared threats"),
        (lambda c: CheckOutcome("PASS", ""), "empty reason"),
        (lambda c: None, "no valid outcome"),
    ],
)
def test_bad_executor_outcomes_are_errors(run, fragment):
    result = run_checks(good_ctx(), REQUIRED, [spec("t.rule", run)])
    validate(result)
    check = by_id(result)["t.rule"]
    assert check["status"] == "ERROR"
    assert fragment in check["reason"]
    assert check["reason"].isascii()
    assert result.evidence == ()


def test_finding_evidence_is_collected():
    result = run_checks(good_ctx(), REQUIRED, [spec("t.rule", finds)])
    validate(result)
    assert by_id(result)["t.rule"]["status"] == "FINDING"
    (ev,) = result.evidence
    assert ev["source"]["rule_id"] == "t.rule"
    assert ev["excerpt"] == {"sha256": hashlib.sha256(b"---").hexdigest(), "length_bytes": 3, "text": None}


def test_duplicate_evidence_ids_are_idempotent():
    result = run_checks(good_ctx(), REQUIRED, [spec("t.a", finds), spec("t.b", finds)])
    assert len(result.evidence) == 1


# --- planner-only states ----------------------------------------------------

def test_not_applicable_only_via_planner_rule():
    rule = NaRule("no-scripts", lambda ctx: True)
    result = run_checks(good_ctx(), REQUIRED, [spec("t.rule", finds, na_rules=(rule,))])
    validate(result)
    check = by_id(result)["t.rule"]
    assert (check["status"], check["na_rule"]) == ("NOT_APPLICABLE", "no-scripts")
    assert result.evidence == ()


def test_broken_na_rule_is_error():
    def broken(_ctx):
        raise KeyError("x")

    result = run_checks(good_ctx(), REQUIRED, [spec("t.rule", passes, na_rules=(NaRule("r", broken),))])
    assert by_id(result)["t.rule"]["status"] == "ERROR"


def test_budget_exhaustion_skips_rules_but_never_structural_checks():
    ctx = zip_ctx(Entry(NAME, GOOD), after_eocd=b"JUNK")
    result = run_checks(ctx, REQUIRED, [spec("t.rule", passes, requires=())], budget_exhausted=lambda: True)
    validate(result)
    checks = by_id(result)
    assert checks["t.rule"]["status"] == "SKIPPED"
    assert checks[CHECK_INTAKE]["status"] == "FINDING"
    assert len(result.evidence) == 1


def test_slow_optional_check_cannot_starve_required_checks():
    # ST-011d: "a.slow" sorts before "z.required" but is optional, so it runs last.
    spent = []

    def slow(_ctx):
        spent.append(True)  # uses up the whole budget
        return CheckOutcome("PASS", "Nothing observed.")

    checks_ = [spec("a.slow", slow), spec("a.then", passes), spec("z.required", passes)]
    result = run_checks(good_ctx(), (*REQUIRED, "z.required"), checks_, budget_exhausted=lambda: bool(spent))
    validate(result)
    checks = by_id(result)
    assert checks["z.required"]["status"] == "PASS"
    assert checks["a.slow"]["status"] == "PASS" and checks["a.then"]["status"] == "SKIPPED"
    assert [c["id"] for c in result.checks] == sorted(c["id"] for c in result.checks)


# --- policy validation ------------------------------------------------------

def test_unknown_required_check_is_a_usage_error():
    with pytest.raises(PolicyError) as exc:
        run_checks(good_ctx(), [CHECK_INTAKE, "future.check"])
    assert exc.value.code == "unknown_required_check"


def test_empty_required_checks_rejected():
    with pytest.raises(PolicyError, match="no_required_checks"):
        run_checks(good_ctx(), [])


def test_duplicate_or_shadowing_check_ids_rejected():
    with pytest.raises(ValueError):
        run_checks(good_ctx(), REQUIRED, [spec("t.rule", passes), spec("t.rule", passes)])
    with pytest.raises(ValueError):
        run_checks(good_ctx(), REQUIRED, [spec(CHECK_INTAKE, passes)])


def test_check_must_declare_threats():
    with pytest.raises(ValueError):
        run_checks(good_ctx(), REQUIRED, [spec("t.rule", passes, threats=())])


# --- determinism (P1, P10) --------------------------------------------------

def test_catalog_order_and_reruns_do_not_change_output():
    extras = [spec("t.a", finds), spec("t.b", passes), spec("t.c", _raises)]
    a = run_checks(good_ctx(), REQUIRED, extras)
    b = run_checks(good_ctx(), REQUIRED, list(reversed(extras)))
    as_json = lambda r: canonicalize({"checks": list(r.checks), "evidence": list(r.evidence)})
    assert as_json(a) == as_json(b)
    assert [c["id"] for c in a.checks] == sorted(c["id"] for c in a.checks)


def test_context_is_never_partial():
    ctx = zip_ctx(Entry(NAME, GOOD), after_eocd=b"JUNK")
    assert isinstance(ctx, CheckContext)
    assert ctx.snapshot is None and ctx.manifest is None and ctx.skill_md is None
