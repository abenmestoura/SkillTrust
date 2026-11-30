# SkillTrust Token Consumption Engine (STCE)

Status: **specification, proposed (2026-11-30)**. Nothing in this document is implemented. No dependency is added. No existing component is changed for STCE until a dedicated ticket is approved.

## 1. Purpose and non-goals
STCE describes how much context a skill costs a coding agent: what is loaded at startup, what is loaded on demand, and what a task costs end to end. It targets Codex, Claude Code and Gemini CLI first. Agent profiles are data (§6), so other agents can be added later.

Non-goals:
- **No security signal.** STCE never changes, softens or improves a security verdict, coverage status or finding (§8).
- **Tokens are not quotas.** Subscription plan limits (messages, rate windows, weekly caps) are not token counts and are not derived from them. STCE never claims "this skill uses X % of your plan".
- **Fewer tokens is not better by itself.** A skill that saves tokens but lowers task quality or success rate is not more efficient. Efficiency is only reported together with quality (L3).

## 2. Three levels, three kinds of claim

| Level | Name | Claim type | Needs execution | Needs LLM / paid API | Milestone |
|---|---|---|---|---|---|
| L1 | Static token analysis | **Computed** from package bytes | No | No | proposed M3+ (after M2 core) |
| L2 | Estimated usage | **Estimate** from L1 and declared assumptions | No | No | after L1 |
| L3 | Measured benchmark | **Measurement** from real agent runs | Yes, isolated | Yes (the agent's own model) | M7, behind reviewed isolation |

Every number in a report carries its level, method and assumptions. An L2 value is never labeled, displayed or exported as a measurement. A UI shows L2 values with an "estimate" badge and the assumption set, and never next to an L3 value without the label.

## 3. L1: static token analysis
Input is the immutable snapshot and manifest from M1 (no re-read of the target, no execution, no network).

Outputs, per file and per package:
- **Token counts per tokenizer.** Each count records the tokenizer id, its version and digest, and whether it is `exact` (the provider's published offline tokenizer) or `approximate` (a documented proxy such as a byte or character heuristic, or a different-model BPE).
  - Offline tokenizers are not published for every provider or model. When none is available, STCE reports `approximate` with the proxy named, never an exact-looking number.
  - A provider's online counting endpoint is a network call to a third party with the skill content. It is not used in L1. It may only be offered later as an explicit, opt-in mode (TT-016-style consent).
  - Which tokenizers exist, and their licenses, is verified at implementation time (LICENSES.md), not assumed here.
- **Context tiers**, using each agent profile's loading model (§6):
  - `startup`: what the agent loads to know the skill exists (typically name and description from the frontmatter);
  - `on_activation`: the SKILL.md body when the skill is selected;
  - `on_demand`: referenced files (scripts, references, assets) read only when the instructions point to them;
  - `never_loaded`: files no instruction refers to.
- **Reference graph.** Links and relative paths from SKILL.md to package files, resolved only inside the manifest. Unresolvable or out-of-package references are listed, not followed.
- **Inter-skill dependencies.** Mentions of other skills by name are recorded as declared text. STCE does not fetch or resolve other skills; a dependency's cost is "unknown" unless that skill is also analysed.
- **Redundancy.** Exact duplicate files (same digest) and large duplicated blocks (normalized line shingles, bounded input). Reported as a size fact, not a defect.
- **Oversized files.** Files and tiers above configurable thresholds, with the threshold shown.
- **Recommendations.** Deterministic, rule-based and explainable (for example "move this 40 KB table from the SKILL.md body to a referenced file"). Each recommendation names the rule and the numbers it used. No LLM-written advice.

L1 is deterministic: same snapshot + same tokenizer versions + same profiles ⇒ byte-identical L1 output (JCS).

## 4. L2: estimated usage
L2 turns L1 counts into scenario estimates. It never runs the skill.

- **Scenarios:** `simple`, `intermediate`, `complex`, each a declared set of assumptions:
  - which tiers are loaded and how many on-demand files are read;
  - number of agent turns and how much skill context is resent per turn;
  - the output-token range per turn;
  - whether prompt caching applies, and its assumed hit rate.
- **Outputs:** input and output token ranges per task, then per day and per month for a declared task frequency.
- **Cost:** tokens × price, per model. Prices are versioned data files with the source URL, retrieval date and currency. A report shows the price-table version it used. Missing or stale prices produce "cost unavailable", never a guessed price. Cached-input and batch prices are separate lines when the provider publishes them.
- **Comparisons:** between agent profiles and between versions of the same skill (L1 diff + same scenario set).
- **Explicit assumptions:** every L2 result embeds the scenario definition, profile versions and price-table version, so another person can recompute it.
- **Ranges, not points:** L2 reports low / central / high values from the scenario bounds. It does not report confidence intervals, because nothing was sampled.

## 5. L3: measured benchmark (M7)
L3 measures real agent runs. It requires executing an agent with the skill, which is dynamic execution: forbidden in the MVP (AGENTS.md) and allowed only in M7 behind reviewed isolation (§8).

- **Design:** paired runs on a fixed task set, with and without the skill (and between versions or agents), same model, settings and task order randomization (BENCHMARK.md, functional evaluation).
- **Measured per run:**
  - input, output, cached-read, cache-write and reasoning tokens, as reported by the provider or agent;
  - wall-clock duration;
  - task success (pre-registered check) and quality (blinded rubric);
  - errors and aborted runs (reported, never dropped).
- **Statistics:**
  - repeated runs per cell;
  - intervals: Wilson for success rates, bootstrap for token and duration distributions;
  - paired tests for with/without comparisons;
  - **cost per successful task** = total cost of all runs / number of successful runs.
- **Recorded with every result:** model id and version, agent name and version, agent configuration, scenario and task-set version, methodology version, number of runs, date, and price-table version.
- **Version history:** results are keyed by skill manifest digest, so each version has its own history.
- **Community data (optional, later):** submitted results are accepted only as signed, schema-validated aggregates (no prompts or outputs). They are shown separately from SkillTrust-run results and need anti-manipulation controls (§8).

Existing tools to study before L3 design (not evaluated yet, no claim about their behaviour or license): ccusage, Tokscale, token-stats, and each provider's official usage reporting. Their identity, license and data model are verified at implementation time.

## 6. Agent profiles
A profile is a versioned data file, not code:
- agent id and version range;
- skill discovery and loading model (what is loaded at startup, on activation, on demand);
- default tokenizer and model family for L1;
- source documentation URLs and the date they were checked.

Loading models for Codex, Claude Code and Gemini CLI are taken from each vendor's documentation at implementation time, with the date checked. They change across versions, so a profile records its validity range. Behaviour not documented by the vendor is marked `assumed`.

## 7. Report and data model
- A separate `token_efficiency` section in the report, or a separate report. It never goes into the security `verdict`, `coverage` or `findings`.
- Each value: `{value | range, unit, level: L1|L2|L3, method, exact|approximate|estimate|measured, assumptions_ref}`.
- JSON Schemas are added under `schemas/` only when the STCE ticket is approved (ADR-020).

## 8. Security and privacy
- **No telemetry by default.** Nothing leaves the machine unless the user explicitly opts in for a given action.
- **No collection** of private prompts, conversations, source code, secrets or file contents. Community submissions are aggregates only.
- **No execution of untrusted skills during the MVP.** L1 and L2 are static.
- **L3 requires isolation:** disposable VM or container with no host mounts, no credentials except a scoped, budget-capped API key, egress restricted to the model endpoint, time and spend limits, and full teardown. The isolation design is reviewed before M7 (THREAT_MODEL TT-016 and a new threat entry at that time).
- **Hostile skills against STCE itself:** token counting runs on bounded input with the M1 limits; oversized or pathological files produce `incomplete` results, not crashes or unbounded work.
- **Community statistics manipulation:** signed submissions, one result set per signer per skill version, outlier review, separate display from SkillTrust results, and no aggregate shown below a minimum sample size.
- **Separation from security:** STCE output is never an input to STEA, policy or the verdict. A skill with excellent token efficiency and a blocking finding is still blocked. A test will assert that the security report is byte-identical with and without STCE enabled.

## 9. Product integration (post-MVP)
Target experience (PRODUCT_EXPERIENCE.md): paste a GitHub link in a web UI, get the quick report in about 30 seconds, then a permanent passport page per repository with history, including a "Token Efficiency" tab (L1 and L2 immediately, L3 when a benchmark has been run separately). Version and agent comparisons live in that tab.

Constraints: the web UI, GitHub intake and passport are M6 or later and only after the local security gates; L3 is M7. The 30-second figure is a product target, not a guarantee, and depends on repository size and limits.

## 10. Open questions (to decide at ticket time)
1. Which offline tokenizers are usable (license, size, accuracy) for each of the three agents' default models?
2. Where are agent profiles hosted and how are they updated without network access in offline mode?
3. Does L1 ship in the CLI before the web UI, as `skilltrust tokens`? (Recommended: yes.)
4. Minimum run count and task set for L3.
