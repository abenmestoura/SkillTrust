# Decision log

Format: lightweight MADR. Each entry records date, status, context, decision,
alternatives, consequences and verification. Status values: `proposed`,
`accepted`, `superseded by ADR-NNN`, `rejected`.

Owner validation of decisions D1–D12 from the M0 independent review: 2026-11-30.

---

## ADR-001 — Local-first Python core, no mandatory LLM
- Date: 2026-11-30 · Status: **accepted**
- Decision: The core runs locally, offline-capable, with no required LLM, paid API or hosted service.
- Alternatives: hosted SaaS scanner; LLM-first classifier.
- Consequences: semantic threats (prompt injection) have limited static recall; this is a stated limitation, not hidden.
- Verification: offline scan test (M5 gate).

## ADR-002 — Evidence-first verdict
- Date: 2026-11-30 · Status: **accepted**, refined by ADR-013 and ADR-014
- Decision: Verdicts derive from recorded evidence and an explicit policy, never from an opaque score.

## ADR-003 — No target execution in MVP
- Date: 2026-11-30 · Status: **accepted**
- Decision: No target script is run, imported, installed or evaluated before M7 with reviewed isolation.

## ADR-004 — Optional adapters, licenses verified before integration
- Date: 2026-11-30 · Status: **accepted**
- Decision: External scanners are optional subprocess adapters. Each one requires a verified identity, license and interface (see LICENSES.md) before integration.

## ADR-005 — Language
- Date: 2026-11-30 · Status: **accepted**
- Decision: Code, schemas and technical docs in English; onboarding (FIRST_SESSION.md) in French.

## ADR-006 — Project license
- Date: 2026-11-30 · Status: **accepted** (license) / **pending** (name)
- Decision: Apache-2.0 (canonical text in `LICENSE`, SHA-256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`).
- Pending: "SkillTrust" name clearance (PyPI, GitHub, trademarks). Placeholder schema base URI uses the reserved `.invalid` TLD until then.

## ADR-007 — Identifier namespaces (D1)
- Date: 2026-11-30 · Status: **accepted**
- Context: `ST-001` designated both a threat and a backlog ticket.
- Decision: Threat/risk categories use `STT-NNN` (TAXONOMY.md, `taxonomy/threats.json`). Tickets keep `ST-NNN`. Tool threats (threats against SkillTrust) use `TT-NNN` (THREAT_MODEL.md).
- Consequences: Schema pattern `^STT-[0-9]{3}$`. Category membership is validated against the versioned taxonomy file, not hard-coded in the schema.
- Verification: `tests/unit/test_schemas.py::test_taxonomy_*`.

## ADR-008 — Supported platforms (D2)
- Date: 2026-11-30 · Status: **accepted**
- Decision: Linux, macOS and Windows are supported for intake, parsing and reporting. Intake rejects Windows-hostile names on every OS (reserved device names, `:`/ADS, trailing dots/spaces, drive/UNC prefixes) so results do not depend on the host OS. Per-process memory/CPU limits for adapters are best-effort and documented per OS (POSIX `resource`; Windows Job Objects deferred to M3).
- Consequences: Cross-OS determinism tests in CI (M1).

## ADR-009 — Python version (D3)
- Date: 2026-11-30 · Status: **accepted**
- Decision: `requires-python >= 3.12`. Intake code must not rely on interpreter-version-specific zipfile hardening (e.g. CVE-2024-0450 overlap detection); SkillTrust implements its own structural checks.
- Alternatives: 3.11 with a pinned minimum patch (rejected: shorter support window).
- Verification: CI matrix covers 3.12 and latest stable.

## ADR-010 — Dependencies for M0/M1 (D4)
- Date: 2026-11-30 · Status: **accepted**
- Decision: Runtime dependencies: none in M0. Test-only: `jsonschema` (MIT), `pytest` (MIT), installed in a project-local `.venv` from hash-pinned `requirements-dev.txt`. Planned for M1 (needs its own approval at ticket time): a YAML parser (`PyYAML` or `ruamel.yaml`, both MIT) wrapped in a restricted loader. Typer is deferred to ST-010. Pydantic is not adopted; JSON Schemas are the single source of truth (ADR-020, proposed).
- Verification: LICENSES.md generated from installed metadata.

## ADR-011 — Canonical JSON (D5)
- Date: 2026-11-30 · Status: **accepted**
- Decision: Canonical serialization follows RFC 8785 (JCS). Reproducible payloads contain **no floating-point numbers**: probabilities/confidences are integer basis points (0–10000); ratios are integer pairs (`completed`, `planned`). Non-reproducible metadata (timestamps, durations, host) lives in a separate `run` object excluded from digests.
- Verification: `test_no_floats_in_schemas`, `test_no_floats_in_valid_cases`.

## ADR-012 — Raw-byte digests and line endings
- Date: 2026-11-30 · Status: **accepted** (consequence of D5)
- Decision: File digests are SHA-256 over raw bytes, never over decoded or newline-normalized text. The repository sets `* -text` in `.gitattributes`; the manifest documents that git `autocrlf` checkouts produce different digests.

## ADR-013 — Two-axis verdict and hard-deny rules (D6)
- Date: 2026-11-30 · Status: **accepted**
- Decision: Reports carry `risk_verdict ∈ {BLOCKED, REVIEW_REQUIRED, NO_MATERIAL_FINDING}` and `completeness ∈ {COMPLETE, INCOMPLETE}`. `BLOCKED` is reached by a deterministic policy `block_rules` match or by a `confirmed` finding at or above `block_confirmed_min_severity`. Target-induced intake/parse failures become findings (STT-024), not silent `INCOMPLETE`. Full rules: ALGORITHM.md (STEA RFC 0002).
- Supersedes: single `verdict` field and `LOW_OBSERVED_RISK` label of RFC 0001.

## ADR-014 — No numeric risk index in MVP (D7)
- Date: 2026-11-30 · Status: **accepted**
- Decision: The aggregate index `100·∏(1−R_i)` of RFC 0001 is withdrawn. Ordering uses a lexicographic tuple. Any future numeric index requires M4 evidence that it beats max-risk and capped-sum baselines on the frozen held-out set.

## ADR-015 — Passport deferred (D8)
- Date: 2026-11-30 · Status: **accepted**
- Decision: The unsigned passport schema is removed from M0 and archived in `docs/deferred/`. Signed attestations will follow the in-toto attestation framework / Sigstore in M6.

## ADR-016 — CLI exit codes (D9)
- Date: 2026-11-30 · Status: **accepted**
- Decision: Bit-field exit codes, chosen to avoid Click/Typer's usage error code (2) and Python's uncaught-exception code (1):
  - `0` complete scan, no material finding
  - `1` internal error (no verdict)
  - `2` usage error (no verdict)
  - `4` REVIEW_REQUIRED
  - `8` BLOCKED
  - `16` INCOMPLETE (combinable: `20` = review + incomplete, `24` = blocked + incomplete)
- Consequences: Any non-zero code fails a naive CI gate; consumers may mask bits.

## ADR-017 — Fixture storage (D10)
- Date: 2026-11-30 · Status: **accepted**
- Decision: Hostile or skill-shaped fixtures never use the canonical name `SKILL.md` and never live under agent auto-discovery paths (`.claude/`, `.agents/`, `.codex/`, `.cursor/`, `.github/skills`, etc.). They use the `.fixture` suffix, are inert, and are stored as binary in git. A repository hygiene test enforces this. Content likely to trigger antivirus quarantine is stored defanged or encoded (documented per fixture).
- Verification: `tests/unit/test_repo_hygiene.py`.

## ADR-018 — Name clearance
- Date: 2026-11-30 · Status: **proposed**
- Decision pending: owner to confirm the "SkillTrust" name after clearance; consider avoiding certification-like vocabulary ("trust", "passport") in user-facing labels.

## ADR-019 — Benchmark labeling unit (D12)
- Date: 2026-11-30 · Status: **accepted**
- Decision: Ground truth is labeled per (skill version × threat category). Skill-level metrics are derived (any positive category ⇒ positive skill). Synthetic fixtures (30–50) are a regression suite; prevalence-sensitive metrics require a separate real-world corpus.

## ADR-020 — JSON Schemas as single source of truth
- Date: 2026-11-30 · Status: **proposed** (architecture, not part of D1–D12)
- Proposal: Data models are derived from the JSON Schemas (dataclasses + `jsonschema` validation) rather than maintained twice in Pydantic.

## ADR-021 — In-memory intake, no extraction to disk
- Date: 2026-11-30 · Status: **accepted** (owner, at ST-002)
- Decision: Directory and ZIP intake read bounded content into an in-memory, content-addressed snapshot. Nothing is written to disk in M1; adapter materialization (M3) uses generated names in a private temporary directory.

## ADR-022 — Strict in-house ZIP parser, no ZIP64
- Date: 2026-11-30 · Status: **accepted** (owner, at ST-003)
- Decision: ZIP structure is parsed by a small strict parser (stdlib `struct` + `zlib`) rather than `zipfile`, which tolerates prepended data, duplicate names and other parser-differential ambiguities (TT-003) and varies across Python versions. ZIP64 is rejected because no archive within the intake limits needs it. Names without the UTF-8 flag must be ASCII.
- Consequences: Some real-world archives are rejected, notably those made by Windows PowerShell 5.1 `Compress-Archive`, which writes `\` separators (non-conforming to APPNOTE 4.4.17); observed 2026-11-30. Archives from `git archive` and Python `zipfile` were accepted in the same check. Other producers (PowerShell 7, 7-Zip, macOS Archive Utility) have not been tested.

## ADR-023 — File modes are not part of the manifest
- Date: 2026-11-30 · Status: **accepted** (owner, at ST-004)
- Decision: Manifest entries hold only the NFC path, raw-byte SHA-256 and size; `executable` is removed from `manifest.schema.json` (v0.2 unreleased). `manifest_sha256` is therefore a content identity that is identical across operating systems and intake methods. Intake records an `executable` signal from Unix mode bits (POSIX directories, Unix-made ZIP entries) and a `non_nfc_name` signal when a name is not NFC; checks may use these signals.
- Rationale: Windows directories and Windows-made ZIPs carry no reliable execute bit (Windows derives it from file extensions), so including it would make the digest depend on the host and intake method, breaking the M1 determinism gate.
- Consequences: The verdict binding (`manifest_sha256`) does not cover file modes; a mode change after scanning does not change the digest. JCS is implemented in-house for the float-free profile (`src/skilltrust/canonical.py`): integers limited to ±(2^53−1), keys sorted by UTF-16 code units.

## ADR-024 — In-house strict YAML subset for frontmatter
- Date: 2026-11-30 · Status: **accepted** (owner, at ST-005)
- Decision: SKILL.md frontmatter is parsed by an in-house parser (`src/skilltrust/parse/yaml_subset.py`) that accepts only a subset whose meaning is identical under YAML 1.1 and 1.2, and rejects everything else as STT-024. No YAML library is added, so the planned PyYAML/ruamel.yaml runtime dependency of ADR-010 is not needed.
- Rationale: limits parser differentials with the YAML parsers agents use (TT-003), alias expansion (TT-002) and supply-chain exposure (TT-015).
- Consequences: Valid but unusual frontmatter is rejected (flow mappings, multi-line plain scalars, anchors, `|+` chomping, unquoted `yes`/`no`/numbers/dates). Expected values in tests follow the YAML specification; they have not been cross-checked against a YAML library.

## ADR-025 — Package-level evidence and findings
- Date: 2026-11-30 · Status: **accepted** (owner, at ST-006)
- Decision: In `evidence.schema.json` and `finding.schema.json`, `file_sha256` and `path` may be null, meaning the package as a whole; `span` must then be null too. Used when no file can be named: intake failures (a `../x` path is not a valid relpath, a link is never read, ZIP framing errors), an empty package, a missing SKILL.md. The offending path is recorded only escaped (`ascii()`) inside the tool-authored rationale (TT-008). The dedup key uses null for `file_sha256`.
- Rejected alternative: a synthetic file anchor, which would invent a file that does not exist in the package.

## ADR-026 — Unknown required checks are a usage error
- Date: 2026-11-30 · Status: **accepted** (owner, at ST-006)
- Decision: A policy whose `required_checks` names a check unknown to this tool version is rejected before scanning (usage error, exit 2 per ADR-016), so no report is produced with a required check silently missing. An empty `required_checks` is rejected the same way (P6).
- Consequences: A policy written for a newer tool fails on an older one.

## ADR-027 — `anomaly` evidence nature
- Date: 2026-11-30 · Status: **accepted** (owner, ST-007 go)
- Decision: The `nature` enum gains `anomaly`, ordered `anomaly < capability < suspicious_intent < violation`. Native rules declare a signal class that fixes their nature: `format_anomaly` → `anomaly`, `declared_capability` → `capability`, `risky_behavior` and `threat_indicator` → `suspicious_intent`. Static rules never emit `violation`.
- Consequences: Format anomalies (HTML comments, Base64 blobs, non-NFC names) are no longer mislabeled as capabilities. Reports from v0.2 producers stay valid.

## ADR-028 — Native rule engine runs in-process and uses no regular expressions
- Date: 2026-11-30 · Status: **accepted** (owner, ST-007 go)
- Decision: ST-007 runs the native rule engine in the scanner process. The engine (`src/skilltrust/rules/`) uses no regular expressions: matching is done by `str.find`, set membership and single-pass scanners whose cost is bounded by the input limits. A test fails if any module of the rules package imports `re`. A child-process runner with a hard timeout is added with the adapter runner (ST-011).
- Rejected alternatives: a linted regex subset with possessive quantifiers (reduces but does not prove the absence of backtracking); a linear regex engine binding (native dependency).
- Consequences: Python's `re` cannot hang a scan from the rules engine. A running check still cannot be preempted in-process; this is accepted until ST-011.

## ADR-029 — Native rule format, lock and default blocking stance
- Date: 2026-11-30 · Status: **accepted** (owner, ST-007 go)
- Decision: Native rules are JSON objects validated by `schemas/rule.schema.json`, shipped in the package (`src/skilltrust/rules/native/`) and never loaded from the target, working directory, environment or network. Matcher types are a closed set (`literal_any`, `token_sequence`, `codepoint_set`, `frontmatter_key`, `any_of`, `function`); functions come from a registry shipped in the package. `rule_digest = sha256(JCS(rule))`, extended with the SHA-256 of the function module's source bytes for `function` matchers. An append-only lock (`src/skilltrust/rules/lock.json`) maps each `id@version` to its digest; a rule whose digest no longer matches its locked version fails loading, so any behavior change requires a version bump. No native static rule is in a default `block_rules` list before the M4 benchmark measures its false-positive rate.
- Consequences: Severities are those of RULES.md §5.4; changing one is a version bump.

## ADR-030 — Evidence excerpts and ids
- Date: 2026-11-30 · Status: **accepted** (owner, at ST-008)
- Decision: Every evidence with a file and a span carries `excerpt = {sha256, length_bytes, text}` computed over the matched lines (one leading BOM removed, line breaks normalized to LF). `text` is null by default. Text excerpts are opt-in (`EvidenceOptions(text_excerpts=True)`); the text is then redacted (private keys, URL credentials, secret-looking assignments, known token prefixes, JWTs, long mixed-character strings), escaped to printable ASCII and cut to 200 characters. The evidence id is `sha256(JCS(evidence))` over every field except `id` and `excerpt.text`, so enabling excerpts does not change ids.
- Consequences: Redaction is heuristic: an unrecognized secret can appear in an opt-in excerpt, and reports must say so. The default hash of a short, low-entropy line could be guessed by dictionary; accepted for MVP.
- Rejected alternative: no text excerpts before M5 (safer, but reviewers must open files to see matches).


## ADR-031 — STEA implementation choices (ST-009)
- Date: 2026-11-30 · Status: **accepted** (owner, 2026-12-01)
- Decision:
  - **Default policy** `skilltrust.default` 0.1.0, shipped in the package (`src/skilltrust/stea/default_policy.json`): review at `medium`, block confirmed findings at `high`, `block_rules` empty (ADR-029), `required_checks` = the 2 structural checks and the 6 native checks, no `rule_classes`, limits = intake defaults. Policy digest = `sha256(JCS(policy))`; the policy's `taxonomy_version` must equal the tool's.
  - **`rule_classes` keys** use the `source.name:source.rule_id` form, as `policy.schema.json` documents; ALGORITHM.md §2 is aligned on it.
  - **P9 rule:** a non-refuted STT-024 finding backed by non-refuted structural-check evidence (family `native-structure`) makes the result `INCOMPLETE` with reason `TARGET_INDUCED_FAILURE`, even under a policy that does not require the dependent checks.
  - **Ranking:** the third term is the max severity of all non-refuted findings, not of suspected ones only, so that confirming a finding never lowers the rank (P3).
  - Two different results for the same check id are an internal error (`SteaError`), never resolved by order.
- Consequences: STEA is a pure function of (checks, evidence, policy); output is byte-identical across runs and OSes (golden digest test). The policy loader re-checks the schema by hand (no runtime JSON Schema dependency); tests keep both in agreement.

## ADR-032 — CLI on argparse; report for failed intake (ST-010)
- Date: 2026-12-01 · Status: **accepted** (owner, 2026-12-01)
- Decision:
  - The CLI uses the standard library's `argparse`; Typer is not adopted, so SkillTrust keeps zero runtime dependencies. Usage errors exit `2`, matching ADR-016.
  - `skilltrust scan PATH` takes a directory or a ZIP file (a path that is not a directory is read as a ZIP). The report goes to stdout or `--output` as canonical JSON (JCS) plus a newline; a one-line summary with only tool-authored values goes to stderr. `--text-excerpts` enables ADR-030 excerpts; `--no-run-metadata` omits `run` for byte-identical output.
  - A `--policy` file is read with a 1 MiB cap and rejects duplicate keys, floats, NaN and non-UTF-8 input (usage error).
  - `report.manifest_sha256` may be `null` when intake or manifest construction failed; the report is then `INCOMPLETE` with an STT-024 finding (schema change, report v0.2 stays compatible for existing producers).
  - The policy's `max_wall_ms` also bounds the check phase: checks not started before the deadline are `SKIPPED` (structural checks always run), so the result is `INCOMPLETE`.
- Consequences: Help output is plainer than Typer's. `archive_sha256` is null when ZIP intake fails, so a failed report does not identify the archive bytes.

## ADR-033 — Subprocess adapter runner and Gitleaks as first adapter (ST-011)
- Date: 2026-12-01 · Status: **accepted** (owner, 2026-12-01)
- Decision:
  - **Runner** (`src/skilltrust/adapters/runner.py`): the user names the executable explicitly (`--gitleaks EXE`; never a PATH lookup, never from the target); it must be a regular file, not a link, and its SHA-256 is recorded. argv list without a shell, stdin closed, minimal environment, private empty working directory, hard timeout with kill, stdout/stderr size-capped (16 MiB). POSIX: best-effort `RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_CORE=0`. Windows: no per-process limit (Job Objects deferred). Process separation is not a sandbox.
  - **Materialization:** the snapshot is written to a private temporary directory with generated flat names (`f00001`…) and removed afterwards (ADR-021). Target names never reach the tool.
  - **Gitleaks 8.x** (tested: 8.30.1): `gitleaks dir` with an explicit default-rules `--config`, `--gitleaks-ignore-path` on an empty directory, `--ignore-gitleaks-allow`, mandatory `--redact`, `--exit-code 99`. Fail closed (`ERROR`) on timeout, any other exit code, exit/report mismatch, malformed or unredacted output, unknown file, or a logged byte count different from the bytes written (Gitleaks exits 0 on a missing target).
  - **Evidence:** threat STT-003, family `adapter-secrets`, nature `capability`, severity `medium` (taxonomy default), status `suspected`, rule id `gitleaks.<RuleID>`. Secret, Match and Entropy are never copied; evidence of family `adapter-secrets` never gets a text excerpt, even with `--text-excerpts`. `rule_digest` = sha256(JCS({executable_sha256, config_sha256})).
  - The adapter check `skilltrust.adapter.gitleaks` is optional; a policy may require it, and then a scan without `--gitleaks` is a usage error (ADR-026).
- Consequences: Path-based Gitleaks rules and allowlists never apply (generated names): documented false negatives, but the target cannot hide files through allowlisted paths. Secrets from the target sit on disk in the private directory during the run. The child-process runner for native rules announced in ADR-028 is deferred; native rules still run in-process. Real-tool tests are skipped where no Gitleaks binary is installed; CI installs the pinned release (SHA-256 per platform in `scripts/ci_install_gitleaks.py`) and sets `SKILLTRUST_REQUIRE_GITLEAKS`, so a failed install fails the build instead of skipping.

## ADR-034 — Cisco skill-scanner as second adapter (ST-011b)
- Date: 2026-12-01 · Status: **accepted** (owner, 2026-12-01)
- Context: ROADMAP M3 asks for a second verified adapter. Cisco AI Defense `skill-scanner` 2.3.2 (Apache-2.0) is skill-specific, but it needs `SKILL.md` and the real layout, emits no list of scanned files, and pulls ~25 direct dependencies (litellm, openai, anthropic, fastapi…).
- Decision:
  - **Installation:** the user installs `cisco-ai-skill-scanner` in its own virtual environment and names its `skill-scanner` executable explicitly (`--skill-scanner EXE`; never a PATH lookup). Nothing is added to SkillTrust's dependencies. Major version 2 only (tested: 2.3.2).
  - **Invocation:** `skill-scanner scan DIR --format json --policy balanced --cel-mode off` through the ADR-033 runner (no shell, minimal environment, private cwd, timeout, output cap). No `--fail-on-severity`, so exit 0 means a completed scan and anything else is `ERROR`. No networked analyzer flag is ever passed (LLM, meta, VirusTotal, AI Defense, OSV, behavioral, trigger, System One); the Go CEL helper is switched off.
  - **Materialization:** unlike ADR-033, the snapshot is rebuilt with its real relative paths (owner choice, 2026-12-01), because the tool locates `SKILL.md` and follows references between files. Intake already rejected traversal, reserved and caseless-colliding names; the adapter re-checks containment. No `SKILL.md` at the root → `ERROR`.
  - **Coverage gap closed fail-safe:** skill-scanner silently skips files under a `.git` directory, so a package with any `.git` path component (caseless) makes the check `ERROR` instead of a pass.
  - **Fail closed (`ERROR`)** on: non-zero exit, timeout, oversized or malformed JSON, `findings_count` mismatch, a reported `skill_path` other than the materialized directory, a missing core analyzer (static, bytecode, pipeline, correlation), any `analyzers_failed`, an unknown category or severity, an invalid rule id, a reported file that maps to no snapshot file (exact match, else a unique caseless match after `\`→`/`; a null path means the package and maps to `SKILL.md`).
  - **Evidence:** family `adapter-skill-scanner`, status `suspected`, rule id `skill_scanner.<rule_id>`, severity as reported (CRITICAL→critical … INFO→informative), threat and nature from a fixed table of the 17 tool categories (prompt_injection→STT-001, data_exfiltration and tool_chaining_abuse→STT-002, hardcoded_secrets→STT-003, command_injection and resource_abuse→STT-004, obfuscation→STT-007, malware and supply_chain_attack→STT-009, transitive_trust_abuse→STT-012, autonomy_abuse→STT-013, harmful_content→STT-015, policy_violation→STT-016, unauthorized_tool_use→STT-018, unicode_steganography→STT-021, skill_discovery_abuse→STT-022, social_engineering→STT-001). `span` is null: the tool's line numbers are not always file-relative (SKILL.md lines count from the body). No tool text (title, description, snippet, metadata) is copied; the rationale is tool-authored by SkillTrust. Identical evidence is merged (the tool reports some matches twice). `rule_digest` = sha256(JCS({executable_sha256, version, fixed args})).
  - The check `skilltrust.adapter.skill_scanner` is optional; a policy may require it (ADR-026).
- Evidence for the network claim (2026-12-01): a default scan run in-process under a Python audit hook logged no `socket.connect`, `socket.getaddrinfo` or `urllib` event (only `socket.gethostname`); networked analyzers are flag-gated in `analyzer_factory.py`; the Go CEL helper contains no `net.Dial`/`http.Client` symbols and is disabled anyway. Static reading, not a repository-wide guarantee.
- Consequences: adapter evidence cannot block on its own (suspected) but its high/critical findings make the verdict `REVIEW_REQUIRED`. Real target names reach the tool. Coverage cannot be verified file by file (no scanned-file list). The executable SHA-256 identifies the launcher, not the installed Python package, so `rule_digest` pins the version string, not the package files. Real-tool tests are skipped where the tool is not installed; CI does not install it (unpinned transitive dependencies).

## ADR-035 — Source comparison method and Gitleaks check corrections (ST-011c)
- Date: 2026-12-01 · Status: **accepted** (owner, 2026-12-01)
- Decision:
  - **Comparison** (`src/skilltrust/compare.py`, `scripts/compare_sources.py`): descriptive agreement between sources over SkillTrust reports, unit (package × threat) per ADR-019, plus a (package × file × threat) view; a source fires on a unit with non-refuted evidence of at least a given severity; a package whose check for a source did not complete is excluded for that source and listed, never counted as silence. Raw counts only; no precision, recall or superiority claim (M4 needs labels).
  - **Corpora:** 17 inert synthetic packages (`scripts/comparison_corpus.py`, canonical skill file name assembled at run time, ADR-017) and `anthropics/skills` at a pinned commit, read from its ZIP member by member (no absolute or parent paths, regular files, ≤ 5 MiB) and never committed. Results in COMPARISON.md and `comparison/`.
  - **Gitleaks corrections (amends ADR-033):** the scanned byte count must satisfy `bytes of files without a NUL byte ≤ scanned ≤ total written`, because Gitleaks skips binary content types; redaction requires `Secret == "REDACTED"` and `REDACTED` inside `Match`, because Gitleaks keeps context around the redacted value. `Match` is still never copied.
- Consequences: a text file Gitleaks skips, or an unscanned target, still yields `ERROR`; binary files (no secret scanning by Gitleaks) are a documented gap. A file without NUL bytes that Gitleaks detects as binary by its signature makes the check `ERROR` (fail closed). The aggregate count cannot detect a skipped text file compensated by a scanned binary of equal size.

## ADR-036 — Required checks run before optional checks (ST-011d)
- Date: 2026-12-01 · Status: **accepted** (owner, 2026-12-01)
- Context: the planner ran checks in check-id order, so `skilltrust.adapter.*` ran before `skilltrust.native.*`. The scan time budget (`max_wall_ms`) is shared, so a slow optional adapter could make required native checks `SKIPPED` and the scan `INCOMPLETE` (seen once on `anthropics/skills/claude-api` in ST-011c).
- Decision: the planner executes required checks first, then optional ones, each group in check-id order; results stay sorted by check id, so reports are unchanged when the budget is not exhausted (P1, P10). When it is exhausted, optional checks are the ones `SKIPPED`.
- Consequences: a required adapter still shares the budget with the native checks. Native rules alone take about 15 s on a 2 MB package (Windows 11), so the 60 s budget leaves limited room for adapters on large packages; a separate adapter budget is not introduced.

## ADR-037 — Zero Cost Architecture (permanent policy)
- Date: 2026-12-01 · Status: **accepted** (owner, 2026-12-01)
- Context: the owner set free use of SkillTrust's essential features as a non-negotiable, permanent requirement, ahead of the future backend and web layer (ROADMAP M6).
- Decision:
  - **Self-hostable:** every essential feature (intake, native checks, STEA verdict, reports, and later the local backend, cache and history) runs on the user's own machine or server with no account, subscription or hosted SkillTrust service.
  - **No mandatory paid service:** no essential path may require a paid API, paid tier or paid licence. Optional integrations that can cost money (for example skill-scanner's LLM, VirusTotal or AI Defense analyzers, or authenticated GitHub plans) stay opt-in, off by default, and are never needed for a complete scan. Adapters and dependencies must be free and open source, checked in LICENSES.md before installation.
  - **GitHub access** (ST-014 and later) must work within unauthenticated or free-account rate limits, never bypass them, and degrade to an explicit waiting or quota-exhausted state, not to a paid fallback.
  - **Platforms:** Linux is the preferred target for future hosting; Windows stays supported for local development. A platform counts as supported only after its tests have actually run there (today: Ubuntu, Windows and macOS through CI, ADR-010 matrix).
  - **Tokenizers:** none is shipped or enabled. STCE stays a specification until ST-015 verifies a tokenizer's identity, licence and accuracy, and that tokenizer must also meet this ADR.
- Open item: the owner referred to an "NTFS anomaly" that must block public publication. No tracked item matches that name (NTFS appears only in intake path rules, SECURITY_REQUIREMENTS.md). It must be identified and recorded before it can act as a gate.
- Consequences: every future ADR that adds a dependency, service or adapter states its cost and licence; a design that needs a paid service for an essential feature is rejected. Free hosted infrastructure the project already uses for development (GitHub repository and Actions on a public repository) is not part of the product and is not required to run it.
