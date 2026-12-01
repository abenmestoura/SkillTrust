# Project state

Snapshot date: **2026-11-30**. Update this file at each ticket completion. Only verified facts go here; each claim names its evidence.

## Done
| Ticket | Scope | Commit |
|---|---|---|
| M0 | Threat model, taxonomy, ADRs, schemas v0.2, hygiene tests, CI | `9af1e6b` |
| ST-002 | Directory intake (in memory, ADR-021) | `b48514f` |
| ST-003 | Strict ZIP intake (ADR-022) | `d566879` |
| ST-004 | Canonical manifest (ADR-023) | `202865d` |
| ST-005 | SKILL.md parser, strict YAML subset, hidden-content inventory (ADR-024) | `13b4ac7` |
| ST-006 | Check planner, STT-024 structural checks (ADR-025, ADR-026) | `4b97759` |
| ST-007 | 26 native static rules, engine without regex, lock (ADR-027..029) | `3720027` |
| ST-008 | Evidence normalization, hash excerpts, opt-in redacted text (ADR-030) | `5fccf60` |
| ST-009 | STEA correlation, two-axis verdict, default policy, properties P1–P10 (ADR-031) | `bf44c84` |
| ST-010 | JSON report, `skilltrust scan` CLI (argparse), exit codes (ADR-016, ADR-032) | `d716bb6` |
| ST-011 | Subprocess adapter runner and Gitleaks adapter (ADR-033) | `f06bca9` |
| ST-011b | Cisco skill-scanner adapter (ADR-034) | `27768d2` |
| ST-011c | Source comparison, Gitleaks check corrections (ADR-035; COMPARISON.md) | `7181a55` |
| ST-011d | Required checks run before optional adapters (ADR-036) | `baa5c97` |

## Verified foundations (evidence, not documentation)
Local run (Windows 11, Python 3.14) at `3720027`: `pytest -q -rs` → **758 passed, 14 skipped** (platform skips listed below). At `bf44c84` (ST-009): **1440 passed, 14 skipped**. At `d716bb6` (ST-010): **1469 passed, 14 skipped**. At `f06bca9` (ST-011, real Gitleaks 8.30.1 present locally): **1502 passed, 14 skipped**. At `27768d2` (ST-011b, real skill-scanner 2.3.2 present locally): **1537 passed, 14 skipped**.
CI run 46524667543 on `3720027`: Ubuntu, Windows and macOS × Python 3.12 / 3.14, **all 6 jobs passed**. This is the first completed macOS run; earlier macOS jobs got no runner, were cancelled, or failed on a since-fixed ZIP bug.
CI run 46535296613 on `bf44c84` (ST-009): same matrix, **all 6 jobs passed**, including the STEA golden digest.
CI run 46545347096 on `d716bb6` (ST-010): same matrix, **all 6 jobs passed**, including the whole-report golden digest.
CI run 46547271646 on `f06bca9` (ST-011): same matrix, **all 6 jobs passed**: adapter runner and fake-Gitleaks failure paths on all three OSes (POSIX rlimits exercised on Linux and macOS); real-Gitleaks tests skipped there (no binary on CI).
CI run 46567058607 on `7c8f51d` (pinned Gitleaks installed on CI): same matrix, **all 6 jobs passed**, with the real-Gitleaks 8.30.1 tests required and passing on Linux, Windows and macOS. The previous run (46549149828 on `9ac4398`) failed only at the Gitleaks install step on Windows py3.12 (cause unreadable without sign-in); the install script now retries the download and reports failures as annotations.
CI run 46629399169 on `27768d2` (ST-011b): **5 of 6 jobs passed** (Ubuntu and Windows × 3.12/3.14, macOS 3.12), with the fake skill-scanner failure paths on all three OSes; real skill-scanner tests skipped there (not installed on CI). macOS py3.14 was cancelled before starting: no hosted runner was acquired (GitHub capacity), not a test failure.
CI run 46648298791 on `7181a55` (ST-011c): same matrix, **all 6 jobs passed**, including the real-Gitleaks tests with the corrected byte-count and redaction checks.

| Guarantee | Status | Evidence | Gaps |
|---|---|---|---|
| Directory intake, bounded, no link following | Validated (Win, Linux CI) | `tests/unit/test_intake_directory.py` | Symlink tests skipped locally (no privilege); run on Linux CI but not separately confirmed in logs |
| Symlink / junction / reparse rejection | Partly validated | Junction test on Windows; symlink tests on POSIX CI | Directory-swap race between `lstat` and `open` (TT-004) mitigated by identity re-check, not eliminated; Windows lacks `O_NOFOLLOW` |
| ZIP intake (strict framing, no extraction) | Validated | `test_intake_zip.py`, regression for Unix mode without type bits | No ZIP64 by design; nested archives only flagged |
| Temporary files | Validated by design | Intake is in memory (ADR-021); no temp file is created | — |
| Canonical manifest (JCS, NFC, byte order) | Validated | `test_manifest.py`, `test_canonical.py` | — |
| Dir / ZIP digest parity | Validated | parity tests in `test_manifest.py` | Executable bit intentionally excluded (ADR-023) |
| Tamper detection | Validated | changed byte / name / added file ⇒ different digest | No signature yet (M6) |
| Secure SKILL.md parsing | Validated | `test_skill_md.py`, `test_yaml_subset.py` | Subset only; legitimate YAML features outside it are rejected (by design) |
| Hidden-content inventory | Validated | `test_skill_md.py`; rules in `test_rules_catalog.py` | STT-021 rules use it since ST-007 |
| Reproducibility | Validated in-process | reruns and order-independence tests; STEA golden digest (`test_stea.py`) identical on Linux, Windows and macOS (CI run 46535296613) | Whole-report golden digest (`test_cli.py`) identical on Linux, Windows and macOS (CI run 46545347096) |
| STEA verdict (P1–P10) | Validated (Win, Linux, macOS CI) | `tests/unit/test_stea.py` (seeded properties, 60 seeds each); CI run 46535296613 | Pseudo-random, not exhaustive |
| Windows, Linux and macOS | Validated | CI matrix (run 46524667543) | One green macOS run so far |

## Skipped tests (local, 14)
- 5 symlink tests (4 directory, 1 ZIP-adjacent): need the Windows symlink privilege.
- 1 FIFO test: POSIX only.
- 6 tests for names Windows cannot create.
- 1 undecodable filename test: POSIX only.
- 1 case-insensitive filesystem test.

These run on Linux CI, but skip reasons are not printed on success, so per-test execution on CI is not yet proven from logs.

## Residual risks
- TT-004 directory-swap race on live directories: reduced, not removed. Prefer ZIP input for untrusted packages. Accepted by the owner at the ST-007 go (2026-11-30).
- Native rules (ST-007): no in-check preemption; worst-case cost is linear but can reach minutes on a 50 MiB adversarial package (RULES.md §13). Agent flag names not re-verified online.
- No independent review of intake code yet (planned M5).
- Adapters (ST-011): process separation is not a sandbox; Windows has no per-process CPU/memory limit (Job Objects deferred); the package is copied to a private temporary directory during an adapter run, so embedded secrets touch the disk briefly. CI installs the pinned Gitleaks 8.30.1 (SHA-256 checked, `scripts/ci_install_gitleaks.py`) and fails if it is missing; confirmed on all three OSes by CI run 46567058607.
- skill-scanner (ST-011b): real target names reach the tool; no scanned-file list, so coverage is not verified per file (`.git/` content, which it skips, makes the check ERROR); its launcher hash does not pin the installed package; the no-network claim rests on an audit-hook run and source reading; CI does not install it, so its real-tool tests run only locally.
- Shared time budget: required checks now run first (ST-011d), but a required adapter shares the 60 s budget with native rules, which alone take about 15 s on a 2 MB package.
- Native rules still run in-process: the child-process runner ADR-028 announced for ST-011 covers adapters only; moving native rules out of process is deferred.
- Opt-in text excerpts rely on heuristic redaction; default excerpt hashes of short lines could be guessed by dictionary (ADR-030).

## Next
- First usable alpha: `skilltrust scan PATH` on a directory or ZIP.
- M3 done: two adapters, comparison in COMPARISON.md (descriptive, no labels). CI run 46654968830 on `baa5c97` (ST-011d): 5 of 6 jobs passed; macOS py3.12 was cancelled before starting (no hosted runner acquired), not a test failure.
- Zero Cost Architecture (ADR-037): self-hostable, no mandatory paid service, Linux as hosting target. Open item: identify the "NTFS anomaly" the owner named as a publication blocker.
- Next agreed with the owner: backend design tickets, starting with ST-014 (GitHub acquisition review).
- STCE: specification only (TOKEN_EFFICIENCY_ENGINE.md).
