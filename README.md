# SkillTrust Development Kit

Pre-alpha. **Milestones M0–M2 are implemented: a local static scanner with native rules and a JSON report. It is not yet benchmarked or independently reviewed.** SkillTrust does not certify skills and never asserts the absence of vulnerabilities.

- License: Apache-2.0 (`LICENSE`). The project name is pending clearance (ADR-018).
- Start with FIRST_SESSION.md, then read AGENTS.md.
- Specifications: PROJECT_VISION, ARCHITECTURE, THREAT_MODEL, TAXONOMY, SECURITY_REQUIREMENTS, ALGORITHM (STEA RFC 0002), EVIDENCE_SCHEMA, BENCHMARK, ROADMAP, BACKLOG, ACCEPTANCE_CRITERIA, DECISIONS, LICENSES, LANDSCAPE, RULES (ST-007 proposal), TOKEN_EFFICIENCY_ENGINE, PRODUCT_EXPERIENCE, PROJECT_STATE.

## Scanning a skill (pre-alpha)

```
python -m skilltrust scan path/to/skill            # directory or .zip; JSON report on stdout
python -m skilltrust scan skill.zip -o report.json --no-run-metadata
```

Optional secret scanning with a Gitleaks 8.x executable you install yourself: `--gitleaks path/to/gitleaks` (never looked up on PATH).
Optional Cisco skill-scanner 2.x, installed in its own virtual environment: `--skill-scanner path/to/venv/Scripts/skill-scanner.exe` (or `bin/skill-scanner`); only its offline default analyzers are run (ADR-034).

Run it after installing the package, or from the repository root with `PYTHONPATH=src`. The report is canonical JSON (JCS). A one-line summary goes to stderr. Exit codes (ADR-016): `0` no material finding, `4` review required, `8` blocked, `+16` incomplete, `2` usage error, `1` internal error. `NO_MATERIAL_FINDING` is not a safety claim; see the report's `limitations`.

## Running the tests

```
python -m venv .venv
.venv/Scripts/python -m pip install --require-hashes --no-deps -r requirements-dev.txt   # Windows
.venv/bin/python -m pip install --require-hashes --no-deps -r requirements-dev.txt       # POSIX
python -m pytest -q   # with the venv's interpreter
```
