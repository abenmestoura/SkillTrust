"""External scanner adapters: runner and Gitleaks (ST-011; TT-010, TT-011; ADR-033).

A fake Gitleaks (Python script) covers every failure path on all OSes. The
real Gitleaks tests run only when an executable is available
(SKILLTRUST_GITLEAKS, or the checksum-verified copy under .tools/); otherwise
they are skipped with that reason. Secrets are fake values in real formats.
"""

import glob
import io
import json
import os
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from skilltrust import cli
from skilltrust.adapters import ToolFailure, ToolUnusable, load_gitleaks, resolve_executable, run_tool
from skilltrust.adapters.gitleaks import CHECK_ID, FAMILY, Gitleaks, parse_report
from skilltrust.adapters.runner import Executable, private_dir
from skilltrust.checks import CheckIncomplete
from skilltrust.report import scan
from skilltrust.stea import default_policy

from _rulepkg import SKILL, skill_md

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in (ROOT / "schemas").glob("*.schema.json")}
REGISTRY = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in SCHEMAS.values())
REPORT = Draft202012Validator(SCHEMAS["report.schema.json"], registry=REGISTRY)
FAKE = str(Path(__file__).with_name("_fake_gitleaks.py"))
# realpath: on POSIX the interpreter path is often a symlink, which the runner rejects.
REAL_PYTHON = os.path.realpath(sys.executable)
PYTHON = resolve_executable(REAL_PYTHON)
GH = "ghp_" + "Zx9Qw2Er7Ty4Ui1Op6As3Df8Gh5Jk0Lz1234"


class FakeGitleaks(Gitleaks):
    """Runs the fake script through the current Python interpreter."""

    __slots__ = ("mode",)

    def __init__(self, mode="ok", timeout_s=20):
        super().__init__(PYTHON, "8.30.1", timeout_s)
        object.__setattr__(self, "mode", mode)

    def _args(self, workdir, target, config):
        return ["-I", FAKE, self.mode, *super()._args(workdir, target, config)]


def write_skill(root, files):
    root.mkdir(parents=True, exist_ok=True)
    (root / SKILL).write_bytes(skill_md())
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
    return root


def adapter_check(report):
    return {c["id"]: c for c in report["checks"]}[CHECK_ID]


# --- fake tool: contract and fail-closed paths ---------------------------------------

def test_fake_tool_finding_becomes_schema_valid_evidence(tmp_path):
    target = write_skill(tmp_path / "s", {"scripts/env.sh": "a\nKEY=FAKE_SECRET_MARK\n"})
    result = scan(target, default_policy(), adapters=[FakeGitleaks()], run_metadata=False)
    REPORT.validate(result.report)
    check = adapter_check(result.report)
    assert check["status"] == "FINDING" and check["executor"] == {"kind": "adapter", "name": "gitleaks", "version": "8.30.1"}
    (ev,) = [e for e in result.report["evidence"] if e["source"]["kind"] == "adapter"]
    assert ev["path"] == "scripts/env.sh" and ev["span"] == {"start_line": 2, "end_line": 2}
    assert ev["threat_id"] == "STT-003" and ev["family"] == FAMILY and ev["status"] == "suspected"
    assert result.report["adapters"] == [FakeGitleaks().report_entry()]
    assert "FAKE_SECRET_MARK" not in json.dumps(result.report)


def test_fake_tool_clean_package_passes(tmp_path):
    result = scan(write_skill(tmp_path / "s", {"a.sh": "echo ok\n"}), default_policy(), adapters=[FakeGitleaks()])
    assert adapter_check(result.report)["status"] == "PASS"


def test_secret_evidence_never_gets_text_excerpts(tmp_path):
    target = write_skill(tmp_path / "s", {"env.sh": "KEY=FAKE_SECRET_MARK\n"})
    report = scan(target, default_policy(), adapters=[FakeGitleaks()], text_excerpts=True).report
    (ev,) = [e for e in report["evidence"] if e["family"] == FAMILY]
    assert ev["excerpt"]["text"] is None and ev["excerpt"]["sha256"]


@pytest.mark.parametrize(
    ("mode", "code"),
    [
        ("sleep", "gitleaks_tool_timeout"),
        ("error", "gitleaks_exit_1"),
        ("wrong_exit", "gitleaks_exit_output_mismatch"),
        ("unredacted", "gitleaks_unredacted_output"),
        ("unredacted_match", "gitleaks_unredacted_output"),
        ("skip_text", "gitleaks_byte_count_mismatch"),
        ("unknown_file", "gitleaks_unknown_file"),
        ("bad_rule", "gitleaks_malformed_output"),
        ("malformed", "gitleaks_malformed_output"),
        ("no_count", "gitleaks_no_byte_count"),
        ("miscount", "gitleaks_byte_count_mismatch"),
        ("huge", "gitleaks_tool_output_too_large"),
    ],
)
def test_tool_failures_are_errors_never_passes(tmp_path, mode, code):
    target = write_skill(tmp_path / "s", {"env.sh": "KEY=FAKE_SECRET_MARK\n"})
    adapter = FakeGitleaks(mode, timeout_s=3 if mode == "sleep" else 20)
    result = scan(target, default_policy(), adapters=[adapter])
    check = adapter_check(result.report)
    assert check["status"] == "ERROR" and check["reason"] == f"Analysis incomplete: {code}."
    assert not [e for e in result.report["evidence"] if e["source"]["kind"] == "adapter"]
    assert "real-secret-value" not in json.dumps(result.report)


@pytest.mark.parametrize("mode", ["skip_binary", "context_match"])
def test_skipped_binaries_and_context_matches_are_accepted(tmp_path, mode):
    # ST-011c: Gitleaks skips binary content types and keeps context around redacted values.
    files = {"env.sh": "KEY=FAKE_SECRET_MARK\n", "font.ttf": b"\x00\x01binary\x00"}
    result = scan(write_skill(tmp_path / "s", files), default_policy(), adapters=[FakeGitleaks(mode)])
    assert adapter_check(result.report)["status"] == "FINDING"


@pytest.mark.parametrize(("low", "high", "ok"), [(5, 5, True), (3, 9, True), (6, 9, False), (1, 4, False)])
def test_parse_report_byte_range(low, high, ok):
    if ok:
        assert parse_report(0, b"[]", b"scanned ~5 bytes\n", low, high) == []
    else:
        with pytest.raises(CheckIncomplete):
            parse_report(0, b"[]", b"scanned ~5 bytes\n", low, high)


def test_out_of_range_span_is_rejected_by_normalization(tmp_path):
    result = scan(write_skill(tmp_path / "s", {"env.sh": "KEY=FAKE_SECRET_MARK\n"}), default_policy(),
                  adapters=[FakeGitleaks("bad_span")])
    assert adapter_check(result.report)["reason"] == "Check produced invalid evidence: span_out_of_range."


def test_required_adapter_failure_makes_the_scan_incomplete(tmp_path):
    raw = {**default_policy().raw, "required_checks": [*default_policy().raw["required_checks"], CHECK_ID]}
    from skilltrust.stea import load_policy

    result = scan(write_skill(tmp_path / "s", {"a.sh": "x\n"}), load_policy(raw), adapters=[FakeGitleaks("error")])
    assert result.report["completeness"] == "INCOMPLETE" and result.exit_code & 16


def test_adapter_failure_on_intake_failure_is_error(tmp_path):
    bad = tmp_path / "bad.zip"
    bad.write_bytes(b"not a zip")
    result = scan(bad, default_policy(), adapters=[FakeGitleaks()])
    assert adapter_check(result.report)["status"] == "ERROR"


def test_temporary_copy_is_removed(tmp_path, monkeypatch):
    seen = []
    real = private_dir

    from contextlib import contextmanager

    @contextmanager
    def spy():
        with real() as path:
            seen.append(path)
            yield path

    monkeypatch.setattr("skilltrust.adapters.gitleaks.private_dir", spy)
    scan(write_skill(tmp_path / "s", {"env.sh": "KEY=FAKE_SECRET_MARK\n"}), default_policy(), adapters=[FakeGitleaks()])
    assert seen and not any(os.path.exists(p) for p in seen)


@pytest.mark.parametrize(
    ("returncode", "stdout", "stderr", "code"),
    [
        (0, b"[]", b"scanned ~5 bytes\n", None),
        (0, b"[]", b"scanned ~5 bytes\nscanned ~5 bytes\n", "gitleaks_no_byte_count"),
        (0, b"[]", b"scanned ~abc bytes\n", "gitleaks_no_byte_count"),
        (0, b"{}", b"scanned ~5 bytes\n", "gitleaks_malformed_output"),
        (0, b"[1]", b"scanned ~5 bytes\n", "gitleaks_malformed_output"),
        (0, b"\xff", b"scanned ~5 bytes\n", "gitleaks_malformed_output"),
        (99, b"[]", b"scanned ~5 bytes\n", "gitleaks_exit_output_mismatch"),
        (-9, b"[]", b"scanned ~5 bytes\n", "gitleaks_exit_abnormal"),
    ],
)
def test_parse_report(returncode, stdout, stderr, code):
    if code is None:
        assert parse_report(returncode, stdout, stderr, 5, 5) == []
    else:
        with pytest.raises(CheckIncomplete) as exc:
            parse_report(returncode, stdout, stderr, 5, 5)
        assert exc.value.code == code


# --- runner -------------------------------------------------------------------------

def test_resolve_executable_rejects_missing_and_directories(tmp_path):
    with pytest.raises(ToolUnusable):
        resolve_executable(tmp_path / "missing")
    with pytest.raises(ToolUnusable):
        resolve_executable(tmp_path)


def test_runner_uses_minimal_env_and_private_cwd(tmp_path, monkeypatch):
    monkeypatch.setenv("SKILLTRUST_PARENT_SECRET", "must-not-leak")
    script = "import os,sys;print(sorted(os.environ));print(os.getcwd());print(os.listdir('.'))"
    with private_dir() as workdir:
        run = run_tool(PYTHON, ["-I", "-c", script], workdir, timeout_s=20)
    out = run.stdout.decode()
    assert run.returncode == 0 and "SKILLTRUST_PARENT_SECRET" not in out and "[]" in out


def test_runner_kills_on_timeout():
    with private_dir() as workdir:
        with pytest.raises(ToolFailure) as exc:
            run_tool(PYTHON, ["-I", "-c", "import time; time.sleep(60)"], workdir, timeout_s=2)
    assert exc.value.code == "tool_timeout"


def test_load_gitleaks_checks_the_version(tmp_path):
    with pytest.raises(ToolUnusable):
        load_gitleaks(tmp_path / "missing", 10)
    with pytest.raises(ToolUnusable) as exc:
        load_gitleaks(REAL_PYTHON, 10)  # Python prints no Gitleaks version
    assert exc.value.code == "gitleaks_unsupported_version"


def test_cli_bad_gitleaks_path_is_a_usage_error(tmp_path):
    err = io.StringIO()
    code = cli.main(["scan", str(write_skill(tmp_path / "s", {})), "--gitleaks", str(tmp_path / "nope")],
                    stdout=io.StringIO(), stderr=err)
    assert code == 2 and "executable_not_found" in err.getvalue()


# --- real Gitleaks (skipped when absent) --------------------------------------------------

def _real_gitleaks():
    env = os.environ.get("SKILLTRUST_GITLEAKS")
    if env:
        return env
    found = sorted(glob.glob(str(ROOT / ".tools" / "gitleaks-*" / "bin" / ("gitleaks.exe" if os.name == "nt" else "gitleaks"))))
    return found[-1] if found else None


REAL = _real_gitleaks()
needs_real = pytest.mark.skipif(REAL is None, reason="Gitleaks executable not available (set SKILLTRUST_GITLEAKS)")


def test_real_gitleaks_is_present_when_required():
    # CI sets SKILLTRUST_REQUIRE_GITLEAKS so a failed install cannot turn into silent skips.
    if os.environ.get("SKILLTRUST_REQUIRE_GITLEAKS"):
        assert REAL is not None and load_gitleaks(REAL, 60).version == "8.30.1"


@needs_real
def test_real_gitleaks_detects_and_redacts(tmp_path):
    adapter = load_gitleaks(REAL, 60)
    target = write_skill(tmp_path / "s", {"scripts/env.sh": f"export GITHUB_TOKEN={GH}\n"})
    result = scan(target, default_policy(), adapters=[adapter], text_excerpts=True)
    REPORT.validate(result.report)
    (ev,) = [e for e in result.report["evidence"] if e["source"]["kind"] == "adapter"]
    assert ev["source"]["rule_id"] == "gitleaks.github-pat" and ev["path"] == "scripts/env.sh"
    assert GH not in json.dumps(result.report) and GH[4:] not in json.dumps(result.report)


@needs_real
def test_real_gitleaks_cannot_be_silenced_by_the_target(tmp_path):
    adapter = load_gitleaks(REAL, 60)
    target = write_skill(tmp_path / "s", {
        "env.sh": f"export GITHUB_TOKEN={GH} # gitleaks:allow\n",
        ".gitleaks.toml": "[allowlist]\npaths = ['.*']\n",
        ".gitleaksignore": "env.sh:github-pat:1\n",
        "node_modules/x.sh": f"T={GH}\n",
    })
    result = scan(target, default_policy(), adapters=[adapter])
    paths = sorted(e["path"] for e in result.report["evidence"] if e["source"]["kind"] == "adapter")
    assert paths == ["env.sh", "node_modules/x.sh"]


@needs_real
def test_real_gitleaks_clean_package_and_cli(tmp_path):
    target = write_skill(tmp_path / "s", {"a.sh": "echo hello\n", "img.bin": bytes(range(256)) * 4})
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(["scan", str(target), "--gitleaks", REAL, "--no-run-metadata"], stdout=out, stderr=err)
    report = json.loads(out.getvalue())
    REPORT.validate(report)
    assert code == 0 and adapter_check(report)["status"] == "PASS"
