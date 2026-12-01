# Threat model of SkillTrust (v0.2)

Scope: threats **against SkillTrust and its users' decisions**. Risks posed by
scanned skills are categorized separately in TAXONOMY.md (`STT-NNN`).

## Assets
Host integrity, user credentials and source code, scanner and rule integrity,
report integrity and correctness, availability, and the user's trust decision
(a wrong "no material finding" is a harm).

## Adversary
Controls every byte, filename, archive structure, metadata field and embedded
instruction of the target. Knows SkillTrust's public rules and adapts to them.
May compromise a third-party scanner or dependency. May try to reuse SkillTrust
output as social proof.

## Trust boundaries
- **B1 Intake**: target bytes → bounded in-memory snapshot.
- **B2 Parser**: snapshot → structured data (frontmatter, Markdown, scripts).
- **B3 Rule engine**: native checks over parsed data.
- **B4 Adapter subprocess**: third-party scanners (M3+). Process separation is **not** a sandbox.
- **B5 Optional model**: LLM receiving untrusted data (post-MVP).
- **B6 Report consumers**: terminal, JSON/SARIF consumers, humans, other agents.
- **B7 Network acquisition / hosted service**: M6+, requires a separate threat model.

## Threats (STRIDE)

| ID | Threat | STRIDE | Boundary | Mitigation | Verified in |
|---|---|---|---|---|---|
| TT-001 | Path traversal / arbitrary write from archive entries | T, E | B1 | No extraction to disk (ADR-021); strict relative-path model | M1 |
| TT-002 | Resource exhaustion: compression bombs, overlapping entries, file counts, deep nesting, YAML alias expansion | D | B1, B2 | Bounds on actual bytes, ratio, entries, depth, time; aliases rejected | M1 |
| TT-003 | Parser differential: scanned content ≠ installed content (duplicate entries, local/central header mismatch, prepended data, duplicate YAML keys) | T, S | B1, B2 | Reject ambiguity (→ STT-024 finding); verdict bound to manifest digest; document re-verification at install | M1 |
| TT-004 | Link and special-file abuse: symlinks, junctions, reparse points, devices, hardlink TOCTOU | I, T | B1 | Never follow; read-once snapshot; opened-descriptor identity check. Residual: a concurrent local writer can swap a directory between listing and re-check (narrow window, documented) | M1 |
| TT-005 | Filename attacks: case/Unicode-normalization collisions, Windows reserved names, ADS, control/bidi characters | T, S | B1, B6 | Collision key `casefold(NFC(path))`; host-independent rejection rules (ADR-008) | M1 |
| TT-006 | Determinism breaks: OS-dependent ordering, locale, line endings | T | B1–B6 | Raw-byte digests, JCS, explicit sort keys (ADR-011, ADR-012) | M1 |
| TT-007 | ReDoS in native rules | D | B3 | Reviewed regex subset, input bounds, per-check time budget, adversarial tests | M2 |
| TT-008 | Report injection: target-derived strings reaching terminals (ANSI), HTML, SARIF or LLM consumers | T, E | B6 | Escape/neutralize; rationale is tool-authored; excerpts off by default | M2, M5 |
| TT-009 | Secret leakage through evidence, excerpts or logs | I | B3, B6 | Hash+position by default; redaction tests | M2 |
| TT-010 | Malicious or compromised adapter/dependency | T, E | B4 | Hash-pinned deps, fixed executable paths, minimal env, output schema validation | M3 — runner in ST-011 (ADR-033); skill-scanner runs from its own venv, no networked analyzer (ADR-034) |
| TT-011 | Adapter failure masked as pass (timeout, crash, malformed output) | R, T | B4 | Fail closed → `ERROR`, never `PASS` | M3 — tested in ST-011/ST-011b (`test_adapters.py`, `test_skill_scanner.py`) |
| TT-012 | Adaptive evasion of public rules | S | B3 | Mutation/obfuscation robustness evaluation; documented limitation | M4 |
| TT-013 | Misuse as certification; forged reports | R, S | B6 | No certification wording; no unsigned passport (ADR-015); signed attestations M6 | ongoing, M6 |
| TT-014 | Development-environment contamination: fixtures auto-loaded by coding agents, antivirus quarantine | T, E | dev | ADR-017 naming/location rules + hygiene test | M0 |
| TT-015 | CI/release supply chain: unpinned actions, `pull_request_target`, broad tokens, typosquatting | T, E | dev | SHA-pinned actions, read-only permissions, hash-pinned installs | M0, M5 |
| TT-016 | Optional model manipulation or remote data transfer | T, I | B5 | No tools/secrets for the model; model output never sets `confirmed`; explicit consent for remote transfer | post-MVP |

## Residual risks
Unknown attack classes, parser bugs, semantic attacks invisible to static
analysis (STT-001, STT-017, STT-023), and false negatives in general. MVP does not
execute target code and cannot establish runtime behavior (ADR-003).
