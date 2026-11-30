# Architecture

## Stack
- Python ≥ 3.12 (ADR-009).
- No runtime dependencies in M0.
- Tests: pytest + jsonschema (ADR-010).
- Typer is planned for the CLI at ST-010.
- JSON Schemas are the single source of truth for data models (ADR-020, proposed).
- The core stays independent of the CLI and of optional dependencies.

## Pipeline
intake → immutable manifest → parser → check planner → subprocess-separated scanner adapters → schema validation → correlation (STEA) → policy → report.

The core is pure and deterministic: no clock, network or environment access. Timestamps live only in the report's `run` object.

## Rules
- **Adapters:**
  - expose capabilities, version, rule digest, timeout and a structured result;
  - process separation is not a sandbox (THREAT_MODEL B4);
  - plugins are never loaded from the target.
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
