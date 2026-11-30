# Evidence model (v0.2)

The schemas live in `schemas/` and are draft 2020-12, with `$id` under `https://schemas.skilltrust.invalid/v0.2/`. That host is a placeholder until name clearance (ADR-006).

| Schema | Role |
|---|---|
| `common.schema.json` | Shared definitions: digests, safe relative paths, ids, severity, basis points, text without control or bidi characters |
| `manifest.schema.json` | Package inventory: NFC path, raw-byte sha256 and size per file; no file modes (ADR-023). `manifest_sha256 = sha256(JCS(manifest))` |
| `evidence.schema.json` | One observation by one rule about one file. It records file digest, path, span, source and rule digest, threat, family, nature, severity, status, rationale, an optional raw score, calibrated confidence (bps or null), an excerpt (hash by default) and related evidence |
| `finding.schema.json` | Deduplicated cluster with an exact key `(file_sha256, threat_id, rule_class, span)` (ALGORITHM.md §2); `file_sha256`, `path` and `span` are null for package-level findings (ADR-025) |
| `check.schema.json` | Planned check, its status, the threats it covers and its executor. `NOT_APPLICABLE` requires a planner `na_rule` |
| `policy.schema.json` | Versioned policy: thresholds, block rules, required checks (at least one), rule classes, limits |
| `report.schema.json` | Tool, manifest digest, intake, policy digest, algorithm, adapters, two-axis verdict, reasons, coverage, per-threat coverage, checks, findings, evidence, limitations. `run` is excluded from the digest |

## Rules
- **Integers only** in reproducible payloads (ADR-011). Raw detector scores are opaque strings and are never treated as calibrated confidence.
- **Unknown values stay `null`.**
- **Status:**
  - `confirmed` requires a `confirmation` record (method plus reference);
  - `refuted` requires a `refutation` record;
  - neither record is allowed on any other status.
- **Conflicting evidence** stays linked through `related`.
- **Text fields** (`rationale`, `reason`, `limitations`) are written by the tool, never copied from the target. They exclude control and bidi characters (TT-008).
- **Semantic checks** that JSON Schema cannot express are enforced in code (ST-004, ST-009):
  - unique and sorted manifest paths;
  - `start_line <= end_line`;
  - `completed <= planned`;
  - deterministic ids;
  - threat ids present in `taxonomy/threats.json`.

## Passport
Deferred (ADR-015). The v0.1 unsigned passport schema is archived in `docs/deferred/`. Signed attestations will use in-toto/Sigstore in M6.
