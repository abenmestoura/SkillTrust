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
- ST-007 Native static checks with positive and negative fixtures (start with STT-004, 007, 012, 018, 021, 024).
- ST-008 Normalize evidence; excerpts off by default; redaction tests.
- ST-009 STEA RFC 0002 correlation and two-axis policy (properties P1–P10).
- ST-010 JSON report and CLI scan (Typer; exit codes per ADR-016).

## M3+
- ST-011 Verify external scanner identity, license and interface; add one adapter (candidates in LICENSES.md).
- ST-012 Benchmark runner and frozen dataset manifest.
- ST-013 Document reproducibility and limitations; SARIF export.
- ST-014 Review GitHub acquisition design before implementation.

Each ticket needs:
- tests;
- threat implications;
- the commands actually run and their results;
- reviewer notes.

Do not skip ahead to UI.
