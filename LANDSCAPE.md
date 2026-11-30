# Landscape and positioning (M0, 2026-11-30)

Method: one round of public web searches on 2026-11-30. This is a snapshot, not
an exhaustive or evaluated comparison; no tool below was installed or run.

## Existing skill-focused scanners

| Project | Form | License | Observed positioning |
|---|---|---|---|
| Cisco AI Defense `skill-scanner` | Python CLI / PyPI `cisco-ai-skill-scanner` | Apache-2.0 | Detects prompt injection, exfiltration and malicious code patterns; CI mode |
| NVIDIA SkillSpector | CLI + agent extension | Apache-2.0 | Pre-install vulnerability/malicious-pattern scan; scoring has been criticized as potentially misleading |
| Snyk `agent-scan` (formerly mcp-scan) | CLI | Apache-2.0 | Scans local agent components (MCP servers, skills); needs Snyk token and network |
| SkillScan (`skillscan`) | CLI | not verified | Pattern detection in SKILL.md; JSON/SARIF output |
| oxidized-agentic-audit | Rust CLI | not verified | Dangerous bash, prompt injection, supply-chain, secrets, frontmatter quality |
| Others (secure-skills, skillguard-cli, SkillsGuard…) | various | mixed | Small or early projects |

## Implications for SkillTrust

1. **"Another skill scanner" is not a differentiated position.** Several
   Apache-2.0 scanners with overlapping rule coverage already exist.
2. **Plausible differentiation (to be demonstrated, not assumed):**
   - a scanner-neutral, versioned **evidence and report format**: normalized evidence, explicit coverage, reasons;
   - **deterministic, reproducible** verdicts bound to a content digest, with no probability-like score (ADR-013, ADR-014);
   - **adapters for existing scanners** (Cisco, NVIDIA…) rather than competing with them — aggregation plus a shared evidence model;
   - **hardened intake** (archive/parser differential defenses, TT-001..006), which most scanners do not document;
   - an **honest benchmark** comparing these scanners under identical scope (M4) — a contribution in itself.
3. **Hypotheses for M4** (ALGORITHM.md §8):
   - **H1:** native rules add recall over the union of existing scanners in specific categories (STT-021 hidden content, STT-024 malformed packages).
   - **H2:** STEA correlation lowers false positives at equal recall.
4. **Risk:** if H1 and H2 both fail, the project's value reduces to the intake
   layer and the report format. That is still useful, but it is a smaller project.

## Sources (searched 2026-11-30)
- https://github.com/cisco-ai-defense/skill-scanner
- https://pypi.org/project/cisco-ai-skill-scanner/
- https://raw.githubusercontent.com/NVIDIA/SkillSpector/HEAD/README.md
- https://towardsdatascience.com/from-green-checkmark-to-real-judgment-auditing-ai-agent-skills-with-skillspector/
- https://github.com/snyk/agent-scan
- https://pypi.org/p/skillscan
- https://docs.rs/crate/oxidized-agentic-audit/latest/source/README.md
- https://semgrep.dev/docs/licensing
