"""Source comparison tables (ST-011c; ADR-035)."""

import pytest

from skilltrust.compare import compare, fired, render_markdown

SOURCES = ["native", "gitleaks", "cisco-skill-scanner"]
OK = ["skilltrust.structure.intake", "skilltrust.adapter.gitleaks", "skilltrust.adapter.skill_scanner"]


def ev(source, threat, path="a.py", severity="medium", status="suspected"):
    src = {"kind": "native", "name": "skilltrust"} if source == "native" else {"kind": "adapter", "name": source}
    return {"source": src, "threat_id": threat, "path": path, "severity": severity, "status": status}


def report(evidence, statuses=None):
    statuses = statuses or {}
    return {"evidence": evidence, "checks": [{"id": c, "status": statuses.get(c, "PASS")} for c in OK]}


def test_fired_filters_refuted_and_low_severity():
    r = report([ev("native", "STT-001"), ev("native", "STT-002", status="refuted"),
                ev("gitleaks", "STT-003", severity="low"), ev("gitleaks", "STT-003", path="b.env")])
    assert fired(r) == {"native": {"STT-001"}, "gitleaks": {"STT-003"}}
    assert fired(r, "medium") == {"native": {"STT-001"}, "gitleaks": {"STT-003"}}
    assert fired(r, "high") == {}
    assert fired(r, by_file=True)["gitleaks"] == {("a.py", "STT-003"), ("b.env", "STT-003")}


def test_pairwise_counts_and_per_threat():
    reports = [
        ("p1", report([ev("native", "STT-003"), ev("gitleaks", "STT-003"), ev("cisco-skill-scanner", "STT-001")])),
        ("p2", report([ev("native", "STT-004")])),
        ("p3", report([])),
    ]
    t = compare(reports, SOURCES)
    assert t["packages"] == 3 and t["sources"] == sorted(SOURCES)
    assert t["per_source"]["native"] == {"packages_completed": 3, "packages_fired": 2, "units": 2}
    pair = {(p["a"], p["b"]): p for p in t["pairwise"]}
    assert pair[("gitleaks", "native")] == {"a": "gitleaks", "b": "native", "packages": 3, "both": 1, "only_a": 0,
                                            "only_b": 1, "union": 2}
    assert pair[("cisco-skill-scanner", "native")]["both"] == 0
    assert t["per_threat"]["STT-003"] == {"cisco-skill-scanner": 0, "gitleaks": 1, "native": 1}
    assert t["failures"] == {s: [] for s in sorted(SOURCES)}


def test_incomplete_source_is_excluded_not_counted_as_silence():
    reports = [
        ("p1", report([ev("native", "STT-003")], {"skilltrust.adapter.gitleaks": "ERROR"})),
        ("p2", report([ev("native", "STT-003"), ev("gitleaks", "STT-003")])),
    ]
    t = compare(reports, SOURCES)
    pair = {(p["a"], p["b"]): p for p in t["pairwise"]}[("gitleaks", "native")]
    assert pair["packages"] == 1 and pair["both"] == 1 and pair["only_b"] == 0
    assert t["failures"]["gitleaks"] == ["p1"] and t["per_source"]["gitleaks"]["packages_completed"] == 1
    # A missing check (adapter not run) is also incomplete.
    t2 = compare([("p", {"evidence": [], "checks": []})], SOURCES)
    assert t2["failures"] == {s: ["p"] for s in sorted(SOURCES)}


def test_order_independent_and_deterministic():
    reports = [(f"p{i}", report([ev("native", f"STT-00{i}")])) for i in range(1, 5)]
    assert compare(reports, SOURCES) == compare(list(reversed(reports)), SOURCES)
    assert render_markdown(compare(reports, SOURCES)) == render_markdown(compare(reports[::-1], SOURCES))


def test_file_view_keeps_files_apart():
    reports = [("p", report([ev("native", "STT-003", path="a.env"), ev("gitleaks", "STT-003", path="b.env")]))]
    by_threat = {(p["a"], p["b"]): p for p in compare(reports, SOURCES)["pairwise"]}[("gitleaks", "native")]
    by_file = {(p["a"], p["b"]): p for p in compare(reports, SOURCES, by_file=True)["pairwise"]}[("gitleaks", "native")]
    assert by_threat["both"] == 1 and by_file["both"] == 0 and by_file["union"] == 2


@pytest.mark.parametrize("kwargs", [{"sources": ["native", "native"]}, {"sources": ["semgrep"]},
                                    {"sources": SOURCES, "min_severity": "severe"}])
def test_bad_arguments(kwargs):
    with pytest.raises(ValueError):
        compare([("p", report([]))], **kwargs)
    with pytest.raises(ValueError):
        compare([("p", report([])), ("p", report([]))], SOURCES)


def test_markdown_has_raw_counts_only():
    text = render_markdown(compare([("p", report([ev("native", "STT-001")]))], SOURCES))
    assert "| native | 1 | 1 | 1 |" in text and "%" not in text and "Incomplete runs" in text
