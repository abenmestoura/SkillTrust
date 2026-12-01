# Source comparison (ST-011c, ROADMAP M3)

Run on 2026-12-01: native rules, Gitleaks and Cisco skill-scanner on the same packages. This is a **descriptive comparison of agreement between tools**, not an accuracy measurement. There are no independent labels, so nothing here is a precision, recall or superiority claim (BENCHMARK.md; that is M4). Raw output: [comparison/st011c-results.json](comparison/st011c-results.json); all tables: [comparison/st011c-tables.md](comparison/st011c-tables.md).

## Setup
- **Tools:** SkillTrust native rules (policy `skilltrust.default` 0.1.0), Gitleaks 8.30.1 (ADR-033), Cisco skill-scanner 2.3.2 with `balanced` preset and offline analyzers only (ADR-034).
- **Synthetic corpus:** 17 inert packages in `scripts/comparison_corpus.py` (2 clean, 15 written to contain 1–2 threats each). The author of the native rules wrote them, so their "intended" threats are author intentions, not labels.
- **Public corpus:** the 19 skill directories of `anthropics/skills` at commit `e4bb5d960d87126ff3b3a8af1a104b7db67560ba` (Apache-2.0 per skill), ZIP SHA-256 `28cc73b0b22d9129002f027bc2420d2a0faef0313e8806d4624adb80f0c2ea08`. Read from the ZIP, never executed; not committed.
- **Unit:** (package × threat), per ADR-019. A source fires on a unit when it produced non-refuted evidence of at least the given severity. A package whose check for a source did not complete is excluded for that source (none in the final run).
- **Reproduce:** `python scripts/compare_sources.py --gitleaks EXE --skill-scanner EXE --public-zip ZIP --out-json FILE --out-md FILE` (about 9 minutes on Windows 11).

## Results

Synthetic, any severity (17 packages):

| Source | Packages with a finding | Units |
|---|---|---|
| cisco-skill-scanner | 17 | 30 |
| gitleaks | 3 | 3 |
| native | 10 | 11 |

| A | B | Both | Only A | Only B |
|---|---|---|---|---|
| cisco-skill-scanner | gitleaks | 3 | 27 | 0 |
| cisco-skill-scanner | native | 3 | 27 | 8 |
| gitleaks | native | 0 | 3 | 11 |

Public, any severity (19 packages):

| Source | Packages with a finding | Units |
|---|---|---|
| cisco-skill-scanner | 11 | 22 |
| gitleaks | 0 | 0 |
| native | 19 | 20 |

| A | B | Both | Only A | Only B |
|---|---|---|---|---|
| cisco-skill-scanner | gitleaks | 0 | 22 | 0 |
| cisco-skill-scanner | native | 0 | 22 | 20 |
| gitleaks | native | 0 | 0 | 20 |

At severity ≥ medium, public: skill-scanner 13 units on 9 packages, native 1 unit on 1 package, Gitleaks 0, no overlap.

Author-intended threats in the synthetic corpus (18 package × threat pairs; author intent, not labels): native fired on 8, skill-scanner on 8, Gitleaks on 3, at least one source on 13. On the 2 clean packages, skill-scanner fired on both (informative `MANIFEST_MISSING_LICENSE`, STT-016), native and Gitleaks on none.

## Observations
1. **Sources are largely complementary, not redundant.** On public skills no unit is shared by any two sources. On synthetic packages, skill-scanner and native share 3 units (STT-004, STT-007, STT-021).
2. **Native coverage is narrow by design:** native rules cover six threats (STT-004, 007, 012, 018, 021, 024). They never fired on prompt injection (STT-001), secrets (STT-003), exfiltration (STT-002), persistence (STT-010), policy bypass (STT-013) or activation hijacking (STT-022). skill-scanner fired on the STT-001, 002 and 003 packages. No source fired on STT-010, STT-013 or STT-022; the persistence and policy-bypass packages got native STT-004 and STT-018 instead.
3. **Secrets:** Gitleaks and skill-scanner agree on all three secret packages; native has no secret rule. Gitleaks fired on no public skill.
4. **Noise sources:** native STT-012 (remote URL, informative) fires on all 19 public skills (266 file-level units), skill-scanner STT-016 (missing license, informative) on every synthetic package. Both are informative and do not change the verdict alone; at ≥ medium they disappear.
5. **Verdicts:** 11 of 19 public skills are `REVIEW_REQUIRED`, each with skill-scanner evidence of medium or higher, and `claude-api` also with native STT-004 (for example STT-002/STT-018 on document skills that read files and use tools). Whether these are true or false positives is unknown without labels.

## Defects found and fixed
The first run made Gitleaks `ERROR` on 4 of 36 packages; both causes were adapter checks that were too strict (fail closed, so no result was hidden):
- Gitleaks skips binary content types (fonts, PDF, archives), so its scanned byte count is lower than the bytes written. The check now requires `bytes of files without a NUL byte ≤ scanned ≤ total` (ADR-035).
- With `--redact`, Gitleaks keeps context around the redacted value in `Match` (for example `KEY=REDACTED`). The check now requires `Secret == "REDACTED"` and `REDACTED` inside `Match`; `Match` is still never copied.

## Defect found, not fixed here
- The time budget (`max_wall_ms`, 60 s) is shared, and adapters run before the native required checks. In the first run `public/claude-api` (normally 21–24 s with both adapters) ran past the budget, its native required checks were `SKIPPED` and the scan was `INCOMPLETE`. A slow optional adapter can therefore make required checks skip. Recorded as ST-011d.

## Limitations
- Same author for native rules and synthetic packages (circular); synthetic threats are author intent only.
- 36 packages, no labels, no uncertainty intervals: no metric is computed and none should be inferred.
- skill-scanner evidence has no line span (ADR-034), so the file-level view is coarse; Gitleaks covers STT-003 only.
- One run on one machine (Windows 11, Python 3.14); timing-dependent completeness (see ST-011d).
