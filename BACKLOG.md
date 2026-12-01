# Ordered backlog

Ticket ids are `ST-NNN`. Threat categories are `STT-NNN` and tool threats are `TT-NNN` (ADR-007).

## M0 — foundations
- M0-1 Repository scaffolding, LICENSE, SECURITY.md, `.gitattributes`. **Done 2026-11-30.**
- M0-2 ADRs for owner decisions D1–D12. **Done 2026-11-30.**
- M0-3 Threat model v0.2 and taxonomy split. **Done 2026-11-30.**
- M0-4 STEA RFC 0002. **Done 2026-11-30.**
- M0-5 License inventory and landscape. **Done 2026-11-30.**
- ST-001 Schemas v0.2 and fixture validation. **Done 2026-11-30.**
- M0-7 Minimal hardened CI. **Written 2026-11-30; not yet run on GitHub.**

## M1 — secure intake, manifest, parser
- ST-002 Bounded local directory intake: reject links, junctions, special files, collisions and Windows-hostile names. **Done 2026-11-30** (`src/skilltrust/intake/`; symlink, FIFO and POSIX-only name tests not yet run: no CI run yet).
- ST-003 Bounded ZIP intake: in-memory, structural ambiguity checks, adversarial tests. **Done 2026-11-30** (`src/skilltrust/intake/zipfile_intake.py`; ADR-022).
- ST-004 Deterministic manifest and digest (JCS, raw bytes, cross-OS). **Done 2026-11-30** (`src/skilltrust/canonical.py`, `src/skilltrust/manifest.py`; ADR-023; cross-OS equality pinned by a golden digest, not yet run on other OSes).
- ST-005 Parse SKILL.md as data (**done 2026-11-30**, `src/skilltrust/parse/`, ADR-024):
  - restricted YAML (no duplicate keys, no aliases, string scalars);
  - hidden-content inventory;
  - size limits.

## M2 — rules, evidence, policy
- ST-006 Check planner and explicit failure states. **Done 2026-11-30** (`src/skilltrust/checks/`; ADR-025, ADR-026).
- ST-007 Native static checks with positive and negative fixtures (STT-004, 007, 012, 018, 021, 024). **Done 2026-11-30** (`src/skilltrust/rules/`, 26 rules; RULES.md; ADR-027, ADR-028, ADR-029).
- ST-008 Normalize evidence; excerpts off by default; redaction tests. **Done 2026-11-30** (`src/skilltrust/evidence/`; ADR-030).
- ST-009 STEA RFC 0002 correlation and two-axis policy (properties P1–P10). **Done 2026-11-30** (`src/skilltrust/stea/`; default policy; ADR-031).
- ST-010 JSON report and CLI scan (exit codes per ADR-016). **Done 2026-12-01** (`src/skilltrust/report.py`, `src/skilltrust/cli.py`; argparse, no runtime dependency; ADR-032).

## M3+
- ST-011 Verify external scanner identity, license and interface; add one adapter (candidates in LICENSES.md). **Done 2026-12-01**: Gitleaks 8.x (`src/skilltrust/adapters/`; ADR-033).
- ST-011b Second adapter: Cisco `skill-scanner` (Apache-2.0). **Done 2026-12-01**: `src/skilltrust/adapters/skill_scanner.py`; ADR-034.
- ST-011c Compare Gitleaks, skill-scanner and native outputs on the same packages (ROADMAP M3). **Done 2026-12-01**: COMPARISON.md; ADR-035 (also fixes two over-strict Gitleaks checks).
- ST-011d Run native required checks before optional adapters, so a slow adapter cannot make required checks SKIPPED (found in ST-011c). **Done 2026-12-01**: planner order; ADR-036.
- ST-012 Benchmark runner and frozen dataset manifest.
- ST-013 Document reproducibility and limitations; SARIF export.
- ST-014 Review GitHub acquisition design before implementation (must meet ADR-037: unauthenticated or free-account limits, no bypass, explicit quota states).

## STCE (proposed, TOKEN_EFFICIENCY_ENGINE.md)
- ST-015 Verify tokenizers (identity, license, accuracy) and agent loading models for Codex, Claude Code, Gemini CLI.
- ST-016 STCE L1 static analysis (tiers, reference graph, redundancy, oversize, rule-based recommendations).
- ST-017 STCE L2 scenarios and versioned price tables; estimates labeled as such.
- ST-018 Study ccusage, Tokscale, token-stats and provider usage reporting (identity, license, data model).
- ST-019 STCE L3 isolated benchmark runner (M7, after isolation review).

Each ticket needs:
- tests;
- threat implications;
- the commands actually run and their results;
- reviewer notes.

Do not skip ahead to UI.
