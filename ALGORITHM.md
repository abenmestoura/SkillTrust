# STEA — RFC 0002 (experimental, supersedes RFC 0001)

STEA (SkillTrust Evidence Aggregation) turns normalized evidence and check
results into findings, a two-axis verdict, coverage and reasons. It is a
deterministic decision procedure, **not** a risk model: it produces no
probability and no numeric safety score (ADR-014). All arithmetic is on
integers (ADR-011).

Changes from RFC 0001: numeric index `100·∏(1−R_i)` withdrawn (it assumed
independence and scored an empty scan as safest); undefined exposure `E` and
weighted coverage removed; single verdict split into two axes (ADR-013);
deterministic `BLOCKED` path via policy hard-deny rules.

## 1. Inputs
- **Evidence** (`schemas/evidence.schema.json`): one observation by one rule of one source (native or adapter).
- **Checks** (`schemas/check.schema.json`): planned units of work, each with status `PASS | FINDING | ERROR | SKIPPED | NOT_APPLICABLE`.
- **Policy** (`schemas/policy.schema.json`): versioned and digested; defines `review_min_severity`, `block_rules`, `block_confirmed_min_severity`, `required_checks` (at least one), `rule_classes` and limits.

Severity order: `informative < low < medium < high < critical` (ranks 1–5; 0 = none).

## 2. Deduplication into findings
Dedup key of evidence `e`:

```
key(e) = (file_sha256, threat_id, rule_class(e), span(e))
file_sha256   = null for package-level evidence (ADR-025); span is then null too
rule_class(e) = policy.rule_classes[source.name + ":" + source.rule_id] if mapped, else source.name + ":" + source.rule_id
span(e)       = (start_line, end_line) or null for whole-file evidence
finding.id    = "fd:" + sha256(JCS(key))
```

- Evidence is merged only on an exact key match. Overlapping spans or a shared file **never** merge distinct rule classes. Cross-tool equivalence exists only through the explicit, versioned `rule_classes` map.
- Duplicate evidence (same `id`) is idempotent.
- All source evidence ids are retained in `finding.evidence_ids` (sorted).

Aggregation per finding (over its evidence):
- `severity` = max severity over non-refuted evidence, or max overall if all are refuted.
- `status`:
  - `confirmed` if any evidence is confirmed;
  - otherwise `refuted` only if **all** evidence is refuted, each with a refutation record;
  - otherwise `suspected`.
- `conflict` = true if refuted and non-refuted evidence coexist. A conflict never refutes.
- `nature` = max of `anomaly < capability < suspicious_intent < violation` (`anomaly` added by ADR-027).
- `families` = sorted distinct detector families of non-refuted evidence. This is informative only in v0.2; corroboration does not change the verdict.
- Calibrated and raw confidence are carried as metadata and **never** used by the verdict in v0.2.

## 3. Verdict
A finding is **material** iff its status is not `refuted` and its severity ≥ `policy.review_min_severity`.

**Risk axis** (first matching rule wins; every matching rule still emits a reason):
1. `BLOCKED` if some non-refuted finding has evidence whose `rule_class` ∈ `policy.block_rules`, **or** some `confirmed` finding has severity ≥ `policy.block_confirmed_min_severity`.
2. `REVIEW_REQUIRED` if some finding is material.
3. `NO_MATERIAL_FINDING` otherwise. This label means "nothing material observed within the policy scope". It is not evidence of absence.

**Completeness axis:**
- `INCOMPLETE` if any id in `policy.required_checks`:
  - is absent from the check results; or
  - has status `ERROR` or `SKIPPED`; or
  - is `NOT_APPLICABLE` without a planner rule (`na_rule`);
- or if a non-refuted `STT-024` finding has non-refuted evidence from the structural checks (family `native-structure`): a target-induced failure is never a complete scan, whatever `required_checks` lists (P9, ADR-031).
- `COMPLETE` otherwise.

**Target-induced failures:** when intake or parsing fails because of target content, STEA emits an `STT-024` finding with severity ≥ `medium` **and** marks the dependent checks `ERROR`. Both axes then reflect it, so an attacker cannot turn a crash into a softer outcome. Implementation (ST-006): the structural checks `skilltrust.structure.intake` and `skilltrust.structure.skill_md` always run and are never skipped; they emit `suspected` STT-024 evidence with severity `high` (TAXONOMY.md default), package-level when no file can be named (ADR-025). Every check that depends on a failed or not-run stage is `ERROR`. Environment failures (I/O) are `ERROR` without STT-024 evidence. A policy requiring a check unknown to the tool is a usage error (ADR-026).

**Confirmation and refutation:**
- `confirmed` requires a documented method and reference: reproducible evidence reviewed against the specific claim. Model agreement is not confirmation.
- `refuted` requires an affirmative refutation record.
- Static native rules emit `suspected` only.

**Exit code** (ADR-016) = `8` if BLOCKED, `4` if REVIEW_REQUIRED, `0` otherwise; plus `16` if INCOMPLETE.

## 4. Reasons
Every satisfied condition in §3 emits a reason `{code, axis, refs}`. Reasons are
sorted by `(axis, code, refs)`. At least one reason is always present, e.g.
`NO_MATERIAL_FINDING_IN_SCOPE`.

## 5. Coverage
- `planned` = applicable checks: all planned checks minus `NOT_APPLICABLE` with an `na_rule`.
- `completed` = planned checks with status `PASS` or `FINDING`.
- `coverage` = `{completed, planned}` as integers, or `null` if `planned = 0`. It is never a float and never weighted.
- **Per-threat coverage:**
  - for each taxonomy category, the same pair over the checks covering that category;
  - categories with `planned = 0` are listed as uncovered.
- `NOT_APPLICABLE` is decided only by the planner, never by an adapter or the target.
- Coverage never overrides required checks.

## 6. Ranking (informative)
To order reports without a numeric score, compare lexicographically:
`(risk_verdict rank, max severity of confirmed, max severity of non-refuted, material count, finding count)`.
The third term covers confirmed and suspected findings: counting suspected only would let the confirmation of a finding lower the rank, which breaks P3 (ADR-031).

## 6a. Reason codes (ST-009)
- Risk: `BLOCK_RULE_MATCH`, `CONFIRMED_AT_BLOCK_SEVERITY`, `MATERIAL_FINDING` (refs: finding ids), `NO_MATERIAL_FINDING_IN_SCOPE` (no refs).
- Completeness: `REQUIRED_CHECK_MISSING`, `REQUIRED_CHECK_ERROR`, `REQUIRED_CHECK_SKIPPED`, `REQUIRED_CHECK_NA_WITHOUT_RULE` (refs: check ids), `TARGET_INDUCED_FAILURE` (refs: finding ids), `ALL_REQUIRED_CHECKS_COMPLETED` (no refs).
- One reason per code; refs sorted and unique.

## 7. Properties (tests, M2 gate)
- **P1 Permutation invariance:** the order of evidence or checks does not change the output.
- **P2 Duplicate invariance:**
  - repeated evidence ids change nothing;
  - same-key evidence merges into one finding.
- **P3 Monotonicity:** adding non-refuted evidence never lowers the risk axis or the rank.
- **P4 Completeness:** degrading a required check to `ERROR`/`SKIPPED`/absent always yields `INCOMPLETE`.
- **P5 Unknowns:** null confidence values never change the verdict.
- **P6 Empty input:** with no checks run, the result is `INCOMPLETE` (the policy requires ≥ 1 required check) and coverage is `null`.
- **P7 Precedence:** a `block_rules` match yields `BLOCKED` regardless of any other input.
- **P8 Conflict:** conflicting evidence never yields `refuted`.
- **P9 Target failure:** a target-induced parse failure yields an `STT-024` finding and `INCOMPLETE`.
- **P10 Determinism:** the output is byte-identical (JCS) across runs and operating systems.

## 8. Evaluation (M4)
STEA is compared against:
- each source alone;
- the union of sources;
- a max-severity baseline.

All comparisons use identical scope and versions (BENCHMARK.md). Aggregation cannot exceed the union's recall. Its hypothesis is **H2**: fewer false positives at equal recall. Recall gains (**H1**) are attributed to native rules, not to STEA.
