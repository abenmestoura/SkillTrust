# SkillTrust Development Kit

Pre-alpha. **Milestone M0 (foundations) is in progress; there is no working scanner yet.** SkillTrust does not certify skills and never asserts the absence of vulnerabilities.

- License: Apache-2.0 (`LICENSE`). The project name is pending clearance (ADR-018).
- Start with FIRST_SESSION.md, then read AGENTS.md.
- Specifications: PROJECT_VISION, ARCHITECTURE, THREAT_MODEL, TAXONOMY, SECURITY_REQUIREMENTS, ALGORITHM (STEA RFC 0002), EVIDENCE_SCHEMA, BENCHMARK, ROADMAP, BACKLOG, ACCEPTANCE_CRITERIA, DECISIONS, LICENSES, LANDSCAPE, RULES (ST-007 proposal), TOKEN_EFFICIENCY_ENGINE, PRODUCT_EXPERIENCE, PROJECT_STATE.

## Running the tests

```
python -m venv .venv
.venv/Scripts/python -m pip install --require-hashes --no-deps -r requirements-dev.txt   # Windows
.venv/bin/python -m pip install --require-hashes --no-deps -r requirements-dev.txt       # POSIX
python -m pytest -q   # with the venv's interpreter
```
