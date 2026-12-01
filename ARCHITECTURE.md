# Architecture

## Stack
- Python ≥ 3.12 (ADR-009).
- No runtime dependencies (the CLI uses the standard library's argparse, ADR-032).
- Tests: pytest + jsonschema (ADR-010).
- JSON Schemas are the single source of truth for data models (ADR-020, proposed).
- The core stays independent of the CLI and of optional dependencies.

## Pipeline
intake → immutable manifest → parser → check planner → subprocess-separated scanner adapters → schema validation → correlation (STEA) → policy → report.

The core is pure and deterministic: no clock, network or environment access. Timestamps live only in the report's `run` object.

## Rules
- **Adapters:**
  - expose capabilities, version, rule digest, timeout and a structured result;
  - process separation is not a sandbox (THREAT_MODEL B4);
  - plugins are never loaded from the target;
  - shipped: Gitleaks 8.x (ADR-033) and Cisco skill-scanner 2.x (ADR-034), each an explicit user-supplied executable.
- **Check results:** each check returns `PASS`, `FINDING`, `ERROR`, `SKIPPED` or `NOT_APPLICABLE` with a justification. Missing results are errors, not passes.
- **Evidence:** store references and hashes, not secrets. Excerpts are off by default.
- **Canonical JSON:**
  - RFC 8785 (JCS), with no floats (ADR-011);
  - file digests are computed over raw bytes (ADR-012).
- **Intake** works in memory without extracting to disk (ADR-021, accepted).
- **Storage and services:** SQLite is optional and comes later. No API or web interface until the local core gates pass.

## GitHub intake (M6, not MVP)
- Explicit HTTPS `github.com` owner/repo and a pinned commit.
- No submodule recursion, hooks, LFS filters or credential forwarding.
- Validate redirects and bound downloads.
- Offline mode forbids all network access.

## Token efficiency engine (proposed, not implemented)
- Separate module reading the same immutable snapshot and manifest; no re-read of the target, no network, no execution (L1, L2).
- Output goes to a separate `token_efficiency` report section; it is never an input to STEA, policy or the verdict.
- Agent profiles, tokenizer descriptors and price tables are versioned data files, not code.
- L3 runs in an isolated runner (M7), outside the core process.
- Details: TOKEN_EFFICIENCY_ENGINE.md.

## Native rule engine (ST-007)
- `src/skilltrust/rules/`: text views and region scanner, declarative matchers, rule functions per category, engine, append-only lock (ADR-029).
- Rules ship in the package and are never loaded from the target. The engine uses no regular expressions (ADR-028).
- `src/skilltrust/checks/native.py`: one check per category (`skilltrust.native.stt0xx`), added to the default catalog; each requires the SKILL.md stage.
- Details: RULES.md.
