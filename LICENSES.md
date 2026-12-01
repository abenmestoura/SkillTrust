# License inventory

Project license: Apache-2.0 (ADR-006). Inventory date: 2026-11-30.

## 1. Installed development dependencies (verified)

Source: `importlib.metadata` of the project-local `.venv`, installed from the
hash-pinned `requirements-dev.txt` (ADR-010). Test-only; none are runtime
dependencies, none are redistributed.

| Package | Version | License (from package metadata) | Pulled in by |
|---|---|---|---|
| pytest | 9.2.0 | MIT | direct |
| jsonschema | 4.26.0 | MIT | direct |
| attrs | 26.1.0 | MIT | jsonschema |
| jsonschema-specifications | 2025.9.1 | MIT | jsonschema |
| referencing | 0.37.0 | MIT | jsonschema |
| rpds-py | 2026.9.1 | MIT | referencing |
| iniconfig | 2.3.1 | MIT | pytest |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause | pytest |
| pluggy | 1.7.0 | MIT | pytest |
| Pygments | 2.21.0 | BSD-2-Clause | pytest |
| colorama | 0.4.6 | BSD (classifier) | pytest (Windows only) |
| typing-extensions | 4.16.0 | PSF-2.0 (PyPI metadata) | referencing (Python < 3.13 only) |

All are compatible with Apache-2.0 for development use.

## 2. Planned dependencies (need approval at ticket time)

| Package | Purpose | Expected license | Status |
|---|---|---|---|
| PyYAML or ruamel.yaml | Restricted frontmatter loader (ST-005) | MIT | to verify from metadata on install |
| Typer (+ Click) | CLI (ST-010) | MIT / BSD-3-Clause | not adopted: argparse used instead (ADR-032) |
| Hypothesis | Property-based tests (M1/M2) | MPL-2.0 (dev-only acceptable) | to verify |

## 3. Candidate external scanners (adapters, M3) — not integrated

"Verified" means confirmed from a public source on 2026-11-30; it does **not**
replace reading the LICENSE file at the pinned commit before integration
(ADR-004).

| Tool | License | Verified? | Adapter compatibility notes |
|---|---|---|---|
| Cisco AI Defense `skill-scanner` | Apache-2.0 | Yes, 2026-12-01 (LICENSE file: Apache 2.0, Cisco Systems; pyproject `Apache-2.0`; PyPI 2.3.2) | Skill-specific; default analyzers static/bytecode/pipeline/correlation; LLM, VirusTotal, AI Defense, OSV are opt-in; default scan made no Python-level network call under an audit hook (2026-12-01); ~25 runtime deps (litellm, openai, anthropic, fastapi…). **Integrated (ST-011b, ADR-034)** as a user-supplied executable in its own venv; never a SkillTrust dependency |
| NVIDIA SkillSpector | Apache-2.0 | Yes (search result) | Skill-specific; produces scores — keep them as raw metadata only |
| Snyk `agent-scan` | Apache-2.0 | Yes | Requires Snyk token and network; may execute commands from MCP configs → **incompatible** with ADR-001/ADR-003 as a default adapter |
| Bandit | Apache-2.0 | No (prior knowledge) | Python scripts in skills |
| Gitleaks | MIT (LICENSE: "Copyright (c) 2019 Zachary Rice") | Yes, 2026-12-01 (LICENSE file, README, v8.30.1 release; Windows x64 zip sha256 matched the published checksums) | **Integrated (ST-011, ADR-033)** as a user-supplied executable, never vendored. Upstream: feature-complete, security patches only |
| TruffleHog | AGPL-3.0 | No (prior knowledge) | Subprocess use only; never vendor or link |
| ShellCheck | GPL-3.0 | No (prior knowledge) | Subprocess use only; never vendor |
| Semgrep CE / Opengrep engine | LGPL-2.1 | No (prior knowledge) | Engine OK as subprocess |
| Semgrep Registry rules | Semgrep Rules License v1.0 (non-OSI; restricts competing/SaaS use) | Partly (docs search; read semgrep.dev/legal/rules-license) | **Do not bundle or redistribute**; third-party registry rules may carry other licenses (e.g. AGPL-3.0) |

## 4. Rules
- No dependency is added without an ADR or ticket-level approval and a row in this file.
- Copyleft tools (GPL/AGPL) are only invoked as separate executables supplied by the user, never vendored.
- Fixtures from public sources need provenance and license recorded next to the fixture.
