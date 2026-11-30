# Benchmark protocol

## Labels
- **Unit:** (skill version × threat category), per ADR-019. Skill-level metrics are derived from it.
- **Fixtures:** 30–50 inert fixtures form a *regression suite*. They are not a statistical benchmark.
- **Real-world corpus:** expand toward 1,000 skills only after labeling quality is demonstrated. Prevalence and FPR estimates require a separate corpus of real public skills.
- **Sources:** licensed public samples and safe synthetic fixtures (ADR-017). Hostile samples are never executed.

## Independence
- Fixtures in the held-out test set are authored independently of the rule author, for example by a different person or a red-team pass. This avoids circularity.
- Two independent human reviewers label the data where feasible, and inter-rater agreement (Cohen's κ) is reported. Simulated agent roles do not count as independent reviewers.
- Disagreements are adjudicated; ambiguous cases are kept separate.

## Splits
- Split by repository, family and near-duplicate cluster into development, calibration and held-out test sets.
- Freeze test labels and hashes before any tuning.

## Comparisons
- **Compared systems:** each source alone, the union of sources, max-severity, and STEA, under identical scope and versions.
- **Hypotheses** (ALGORITHM.md §8):
  - **H1:** native rules add recall;
  - **H2:** STEA lowers false positives at equal recall.
- **Metrics:**
  - precision, recall, FPR, FNR, F1, MCC;
  - abstention/coverage, runtime, memory.
- **Uncertainty:**
  - Wilson or Clopper-Pearson intervals for small samples;
  - cluster bootstrap once the set is large;
  - McNemar for paired comparisons.
- **Prevalence:** report precision adjusted for the corpus prevalence.
- **Robustness:** mutation/obfuscation tests (TT-012).
- **Calibration** metrics apply only to probabilistic outputs.
- **Recall** is compared at matched FPR.
- **Scanner failures** are reported separately.
- No superiority claim without evidence.

## Later: functional evaluation
- Paired tasks with and without the skill.
- Fixed model and settings, repeated trials.
- Blinded rubric; tokens and latency measured.

Never fabricate results.

## Token efficiency benchmark (L3, M7)
- Follows the functional evaluation design above, with isolation (TOKEN_EFFICIENCY_ENGINE.md §5, §8).
- Reports all token types, duration, success rate, blinded quality, and cost per successful task, with intervals.
- Records model, agent version, configuration, scenario, methodology version and number of runs with every result.
- L2 estimates are never mixed with L3 measurements in a table or chart without explicit labels.
