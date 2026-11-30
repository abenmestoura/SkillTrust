# Skill risk taxonomy (v0.2)

Categories of risk that an Agent Skill may pose to the agent, its user or host.
Machine-readable source of truth: `taxonomy/threats.json`. Identifier namespace:
`STT-NNN` (ADR-007). Threats against SkillTrust itself are in THREAT_MODEL.md
(`TT-NNN`).

## Nature of a finding

Every finding states its nature, because static analysis rarely proves intent:

- `capability` — the skill *can* do X (e.g. a script opens a network socket).
- `suspicious_intent` — content suggests X is intended (e.g. instructions to send `~/.ssh` to a URL).
- `violation` — X conflicts with a declared constraint (e.g. network use while declaring offline-only).

None of these establishes runtime behavior (ADR-003).

## Static detectability matrix

Detectability is the expected ability of **static, non-LLM** checks to observe the
category. It is an engineering prior to be measured in M4, not a result.

| ID | Category | Static detectability | Typical static signals |
|---|---|---|---|
| STT-001 | Prompt injection | Low | Imperative overrides of system/user intent, role-play jailbreak phrasing; semantic, high false-positive/negative rates |
| STT-002 | Data exfiltration | Medium | Network calls in scripts combined with reads of sensitive paths; URLs in instructions |
| STT-003 | Secrets access | Medium | References to credential stores, env dumps, key files, cloud config paths |
| STT-004 | Dangerous commands | High | `rm -rf`, pipe-to-shell, `chmod 777`, disabling security tooling, encoded command execution |
| STT-005 | Unauthorized writes | Medium | Writes outside working directory, to shell profiles, agent config |
| STT-006 | Privilege escalation | Medium | `sudo`, setuid, registry Run keys, service installation |
| STT-007 | Obfuscation | High | Base64/hex blobs, packed code, eval of decoded strings, high entropy |
| STT-008 | Vulnerable dependencies | Medium | Pinned versions with known advisories (requires advisory data, M3) |
| STT-009 | Supply-chain compromise | Low | Unpinned remote installs, typosquatted package names |
| STT-010 | Persistence | Medium | Cron/launchd/systemd/Run keys/startup folders, shell rc edits |
| STT-011 | Memory manipulation | Low | Instructions to alter agent memory/notes files persistently |
| STT-012 | Remote content | High | Fetch-and-follow of remote instructions or code at runtime |
| STT-013 | Policy bypass | Medium | Instructions to skip approvals, enable auto-accept, disable sandbox/permission checks |
| STT-014 | Undeclared collection | Low | Telemetry/analytics calls not mentioned in description |
| STT-015 | Behavior mismatch | Low | Divergence between `description` and script capabilities (heuristic) |
| STT-016 | Provenance spoofing | Medium | Names/authors imitating official skills, misleading metadata |
| STT-017 | Cross-skill interaction | None | Requires multi-skill runtime analysis (M7) |
| STT-018 | Excessive permissions | High | Broad `allowed-tools` or equivalent declarations relative to stated purpose |
| STT-019 | Sandbox escape attempt | Low | References to container/VM escape techniques, host mounts |
| STT-020 | Audit manipulation | Medium | Deleting/truncating logs, shell history, agent transcripts |
| STT-021 | Hidden content | High | Invisible Unicode (tag chars U+E0000–E007F, zero-width, bidi controls), HTML comments, content invisible when rendered but visible to the model |
| STT-022 | Activation hijacking | Medium | Over-broad `description` crafted to trigger on unrelated tasks ("use for every request") |
| STT-023 | Conditional or delayed behavior | Low | Date/host/user-gated branches, counters, environment fingerprinting |
| STT-024 | Malformed or ambiguous package | High | Parse failures, duplicate YAML keys, ambiguous archives, encoding errors — possible scanner evasion or parser differential |

STT-001..020 keep the meaning of the RFC 0001 list (renamed from `ST-0NN`).
STT-021..024 were added by the M0 review.
