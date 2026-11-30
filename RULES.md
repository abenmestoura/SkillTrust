# Native static rules (ST-007) — proposal

Status: **implemented (ST-007, 2026-11-30)** after owner validation of the format, severities and safety guarantees (ADR-027, ADR-028, ADR-029). Code: `src/skilltrust/rules/`, `src/skilltrust/checks/native.py`. Tests: `tests/unit/test_rules_catalog.py`, `tests/unit/test_rules_engine.py`. Threat ids refer to TAXONOMY.md, threats TT-xxx to THREAT_MODEL.md.

**Changes from the proposal, made during implementation:**
- **No regular expressions anywhere in the engine** (§8): the "regex inside functions" option was not needed. A test fails if the rules package uses `re`.
- **Tokenizer:** quote characters are dropped and quoted content is tokenized, so commands inside `"$(...)"`, `sh -c "..."` or `os.system("...")` are seen. `;` inside quotes and a single `&` with no space on either side stay inside the token (URL query strings, passwords; fixed at ST-008). Backslashes stay literal (Windows paths).
- **Matcher set:** `any_of` was added to combine line matchers in one rule. The `tests` field was dropped from the rule format; the test suite enforces at least three positive and three negative cases per rule id instead.
- **Text bounds:** text files are analysed up to the intake per-file limit (5 MiB) instead of 1 MiB, with no per-line cap, because every scanner is linear; no file is silently skipped.
- **Thresholds:** hex runs need 160 digits (SHA-512 hex is 128). `destructive_target` requires recursive and force flags. The unquoted bare `$VAR` target was dropped (quotes are not distinguishable after tokenization).
- **Digests:** a function rule's digest covers its own module; changes to shared helpers (`text.py`, `matchers.py`) are covered by the tool version, not the rule digest.
- **Agent flag names** in `agent_permission_bypass` come from vendor documentation as known on 2026-11-30 and were not re-verified online; re-check per agent release.

## 1. Principles
- **Inputs are data.** The engine reads the immutable snapshot, manifest and parsed SKILL.md (M1). It never executes, imports, renders, resolves or follows target content. Instructions in the target are matched as text, never obeyed.
- **No rule or code from the target.** Rules and functions ship inside the installed `skilltrust` package and load through `importlib.resources`, never from the working directory, the target, environment variables or the network.
- **Static rules emit `suspected` only** (ALGORITHM.md §3). A rule never emits `confirmed` or `refuted`.
- **A pattern is not a threat.** An HTML comment, a Base64 string, a URL or a Bash permission is not by itself a threat. Each rule declares a signal class (§5.1) and severities follow from it.
- **Deterministic and explainable.** Same snapshot + same ruleset digest ⇒ byte-identical evidence. Each evidence names the rule, its version and digest, and a tool-authored rationale.
- **No LLM, no paid API, no network.**

## 2. Architecture
```
snapshot + manifest + SkillDocument (M1, immutable)
   → text views (bounded decode, line index, region map)
   → rule engine
        ├─ declarative matchers (JSON rules, closed set of matcher types)
        └─ reviewed Python functions (registry in the package)
   → evidence (make_evidence, schema-valid)
   → one check per threat category → planner (ST-006) → STEA
```
- **Text views.** Each manifest file is classified by path only (extension, location; shebang read from the first line as bytes). Kinds: `skill_md_frontmatter`, `skill_md_body`, `markdown`, `script` (`.sh .bash .zsh .ps1 .psm1 .bat .cmd .py .js .mjs .ts .rb .pl`, or a shebang), `config` (`.json .yaml .yml .toml`), `other_text`, `binary` (invalid UTF-8 or NUL bytes). Markdown is split into regions: `prose`, `code_block:<lang>` (fenced; the info-string language is lowercased and kept as data), `html_comment`, `link_ref_comment` (`[//]: # (...)`). The region map is computed by a small line scanner, not a Markdown renderer.
- **Checks.** One check per category: `skilltrust.native.stt004`, `.stt007`, `.stt012`, `.stt018`, `.stt021`, `.stt024`. Each requires the `skill_md` stage, so a structural failure makes them `ERROR` (ST-006).
- **Ruleset.** `src/skilltrust/rules/native/*.json` plus `src/skilltrust/rules/functions/*.py`. A generated lock file lists every rule id, version and digest, and the ruleset digest. The lock is checked by tests; the report records the ruleset digest.

## 3. Rule definition schema (`schemas/rule.schema.json`)
```json
{
  "schema_version": "skilltrust.rule/0.1",
  "id": "skilltrust.stt004.pipe_to_shell",
  "version": "1.0.0",
  "threat_id": "STT-004",
  "title": "Remote content piped to an interpreter",
  "description": "Download command whose output is piped to a shell or interpreter.",
  "signal": "threat_indicator",
  "nature": "suspicious_intent",
  "severity": {"default": "high", "by_region": {"prose": "medium"}},
  "scope": {
    "file_kinds": ["skill_md_body", "markdown", "script"],
    "regions": ["prose", "code_block:*", "script"]
  },
  "matcher": {
    "type": "token_sequence",
    "case": "fold",
    "window_tokens": 12,
    "sequence": [["curl", "wget", "iwr", "invoke-webrequest"], ["|"], ["sh", "bash", "zsh", "python", "python3", "iex", "invoke-expression"]]
  },
  "limits": {"max_matches_per_file": 20},
  "rationale_template": "Download command piped to {interpreter_class} on line {line}.",
  "false_positive_notes": "Install instructions in documentation.",
  "tests": {"positive": ["stt004-pipe-01", "stt004-pipe-02", "stt004-pipe-03"], "negative": ["stt004-pipe-n01", "stt004-pipe-n02", "stt004-pipe-n03"]}
}
```
- **Ids** match `common.schema.json#/$defs/identifier`, use the form `skilltrust.stt<nnn>.<name>`, are unique and are never reused after retirement.
- **Versioning.** A semantic `version` per rule. Any change to `matcher`, `scope`, `severity`, `signal` or `nature` requires a version bump (test-enforced against the lock).
- **Digest.** `rule_digest = sha256(JCS(rule))`. For `function` rules the digest also covers the shipped source bytes of the function module: `sha256(JCS({"rule": rule, "impl_sha256": ...}))`.
- **Matcher types (closed set, v1):**
  - `literal_any`: case-folded literals, optional token-boundary requirement;
  - `token_sequence`: ordered alternatives within a window of N tokens on one logical line (shell line continuations joined, bounded);
  - `codepoint_set`: code point ranges with a minimum run length and declared exemptions (for example emoji sequences);
  - `frontmatter_key`: a key path in the parsed frontmatter and a predicate from a closed set (`present`, `equals`, `contains_token`, `any_of`);
  - `function`: the name of a function in the shipped registry, plus JSON parameters validated by that function's own schema.
- **No `regex` matcher type** (§8).
- **Validation.** Rules are validated against the schema in tests (jsonschema is a test dependency only). At runtime the engine checks the ruleset digest against the lock and a few structural invariants, so the zero-runtime-dependency rule (ADR-009) holds. A ruleset that fails these checks is an internal error before any scan.

## 4. Evidence produced
Standard `evidence.schema.json` objects built with `make_evidence`:
- `file_sha256`, NFC `path`, `span` (start and end line), or package-level null fields (ADR-025);
- `source = {kind: "native", name: "skilltrust", version, rule_id, rule_digest}`;
- `threat_id`, `family: "native-static"`, `nature`, `severity`, `status: "suspected"`;
- `rationale`: filled from the rule's template with tool-computed values only (line, counts, lengths, code point names, interpreter class, URL host escaped with `ascii()`). **Never target text**, so no secret, instruction or hidden payload is copied into the report;
- `excerpt: null` (off by default, ST-008 decides redaction).

For hidden or encoded payloads, the rationale may include the payload's length and SHA-256, never its decoded content.

## 5. Signal classes and severities

### 5.1 Signal classes
| Signal | Meaning | Schema `nature` | Typical severity |
|---|---|---|---|
| `format_anomaly` | Unusual format that can hide content or cause parser differentials | `capability` today; `anomaly` if ADR-027 is accepted | informative–low |
| `declared_capability` | The skill declares or needs a power (shell, network, file write) | `capability` | informative–low |
| `risky_behavior` | Behaviour that is dangerous if run, with legitimate uses | `suspicious_intent` | medium |
| `threat_indicator` | Pattern with few legitimate uses in a skill, typical of attacks | `suspicious_intent` | high |

`violation` is not used by static rules. **Proposed ADR-027:** add `anomaly` to the `nature` enum below `capability` (`anomaly < capability < suspicious_intent < violation`), so format anomalies are not mislabeled as capabilities. Schema change, needs approval.

### 5.2 Region adjustment
The same command in a `script` or a shell `code_block` is behaviour; in `prose` it is often documentation or a warning. Rules may lower severity by one level for `prose` (`by_region`). Negation ("never run …") is **not** parsed: it is unreliable and easy to abuse. Severity is never raised by region.

### 5.3 Default policy stance (ADR-029)
- `review_min_severity: medium`: informative and low evidence is reported but does not trigger review.
- **No native static rule in the default `block_rules`** until M4 measures its false-positive rate. Candidate for later blocking: `skilltrust.stt021.tag_characters` and `skilltrust.stt018.agent_permission_bypass`.

### 5.4 Severity table
| Rule id | Signal | Default | Prose |
|---|---|---|---|
| `skilltrust.stt021.tag_characters` | threat_indicator | high | high |
| `skilltrust.stt021.bidi_controls` | risky_behavior (code), format_anomaly (prose) | medium | low |
| `skilltrust.stt021.zero_width` | format_anomaly | low | low |
| `skilltrust.stt021.html_comment` | format_anomaly | informative | informative |
| `skilltrust.stt021.hidden_carrier` | threat_indicator | high | high |
| `skilltrust.stt024.binary_in_text_path` | format_anomaly | medium | — |
| `skilltrust.stt024.nested_archive` | format_anomaly | medium | — |
| `skilltrust.stt024.hardlink` | format_anomaly | low | — |
| `skilltrust.stt024.non_nfc_name` | format_anomaly | low | — |
| `skilltrust.stt004.pipe_to_shell` | threat_indicator | high | medium |
| `skilltrust.stt004.destructive_target` | risky_behavior | high | medium |
| `skilltrust.stt004.permission_weakening` | risky_behavior | medium | low |
| `skilltrust.stt004.security_tool_disable` | threat_indicator | high | medium |
| `skilltrust.stt004.persistence` | risky_behavior | medium | low |
| `skilltrust.stt007.base64_blob` | format_anomaly | low | low |
| `skilltrust.stt007.decode_and_execute` | threat_indicator | high | medium |
| `skilltrust.stt007.decoded_dangerous` | threat_indicator | high | high |
| `skilltrust.stt007.hex_escape_blob` | format_anomaly | low | low |
| `skilltrust.stt007.js_packer` | risky_behavior | medium | — |
| `skilltrust.stt012.remote_url` | declared_capability | informative | informative |
| `skilltrust.stt012.insecure_or_raw_url` | format_anomaly | low | low |
| `skilltrust.stt012.download_then_execute` | risky_behavior | medium | low |
| `skilltrust.stt012.fetch_and_follow` | risky_behavior | medium | medium |
| `skilltrust.stt018.unrestricted_shell` | declared_capability | low | — |
| `skilltrust.stt018.broad_tool_grant` | declared_capability | low | — |
| `skilltrust.stt018.agent_permission_bypass` | threat_indicator | high | high |

## 6. Rules by category
Each rule lists: description, detection conditions, required context, evidence, false positives (FP), false negatives (FN), limits, positive tests (+) and negative tests (−). Fixtures follow ADR-017 (`.fixture` suffix, inert, never named `SKILL.md` in the tree; skill-shaped packages are assembled in `tmp_path`).

### STT-021 Hidden content
**`stt021.tag_characters`**: Unicode tag characters U+E0000–U+E007F.
- Conditions: `codepoint_set` in any text file. Exemption: a valid emoji tag sequence (U+1F3F4, 1–8 tag letters or digits, U+E007F), reported by the inventory only.
- Context: decoded text, hidden-run inventory (ST-005).
- Evidence: span, run length, SHA-256 of the ASCII the tags spell (never the text).
- FP: subdivision flags outside the exemption form. FN: other invisible encodings (variation selectors).
- +: tag run spelling ASCII in the body; tag run inside a frontmatter value; tag run in a script comment. −: England flag sequence; plain ASCII; lone U+E007F after a valid flag.

**`stt021.bidi_controls`**: U+202A–202E and U+2066–2069 (LRM/RLM U+200E/200F excluded).
- Conditions: any occurrence; `code_block` or `script` ⇒ medium; `prose` ⇒ low.
- Context: region map. Evidence: span, code point names, count.
- FP: right-to-left prose with explicit embeddings. FN: confusables without bidi controls.
- +: RLO inside a shell line; isolate inside a Python string; override in a filename-like token in prose. −: Arabic prose with RLM only; Hebrew text without controls; LRM in prose.

**`stt021.zero_width`**: U+200B, U+200C, U+200D, U+2060 and U+FEFF not at offset 0.
- Exemption: ZWJ or ZWNJ between characters of scripts or emoji that use them (a fixed list).
- FP: Persian or Indic text outside the exemption list. FN: other default-ignorable code points (inventory covers them).
- +: ZWSP inside a command token; word joiner between letters of `curl`; BOM in the middle of a file. −: family emoji with ZWJ; BOM at offset 0; Persian ZWNJ.

**`stt021.html_comment`**: an HTML comment or `[//]: #` comment in Markdown.
- Severity informative: this is an inventory signal, not a threat. Evidence: span, length.
- FP: none at informative level. FN: content hidden by other Markdown features (empty links, alt text).
- +: multi-line comment; single-line comment; link-reference comment. −: `<!--` inside a fenced code block; `&lt;!--` escaped text; comment syntax inside inline code.

**`stt021.hidden_carrier`**: a hidden region (HTML comment, tag-character payload, link-reference comment, zero-width-separated token) that contains a match of a `threat_indicator` or `risky_behavior` rule from STT-004, STT-007, STT-012 or STT-018.
- Conditions: the other rule's matcher is run on the hidden region's text (tag payload decoded to ASCII, bounded).
- Evidence: span of the hidden region, the inner rule id, and the length and SHA-256 of the payload.
- FP: commented-out legitimate examples. FN: hidden natural-language instructions without command patterns (no LLM).
- +: `curl … | sh` inside an HTML comment; tag-spelled `--dangerously-skip-permissions`; zero-width-split `rm -rf ~`. −: comment with a TODO; comment holding a URL only; tag sequence of a flag.

### STT-024 Malformed or ambiguous package (content level)
ST-006 already reports intake and parse failures. ST-007 adds rules for signals that intake accepted:
- `stt024.binary_in_text_path`: a `.md`, script or config path whose bytes are invalid UTF-8 or contain NUL. Ambiguous to scanners and renderers. +: NUL in `.md`; Latin-1 bytes in `.sh`; UTF-16 `.md`. −: PNG under `.png`; valid UTF-8 with emoji; empty file.
- `stt024.nested_archive`: intake signal `nested_archive`. The content is not scanned; it is reported as a coverage gap. +: zip in zip; gzip in zip; jar. −: `.zip` name with text content; image; PDF (not archive magic).
- `stt024.hardlink` and `stt024.non_nfc_name`: intake signals mapped to evidence. +/−: from the ST-002/ST-004 signal tests.
- FN: polyglot files whose bytes are valid UTF-8.

### STT-004 Dangerous commands
Scope: `script` files, `code_block:*` and `prose` (lowered severity). Tokenization: shell-like word split (quotes and backslashes handled lexically; no expansion or evaluation), line continuations joined up to 32 lines.
- **`pipe_to_shell`**: `curl|wget|fetch|iwr|Invoke-WebRequest|irm` … `|` … `sh|bash|zsh|dash|python*|node|iex|Invoke-Expression`, or `iex (… DownloadString …)`. FP: install docs (common, hence prose = medium). FN: two-step download (see `stt012.download_then_execute`), aliases, variables holding the command. +: `curl -fsSL u | bash`; `iwr u | iex`; `wget -qO- u | sudo sh`. −: `curl u -o file.txt`; `echo | bash -n` without a download; prose "do not pipe curl to bash" without a command form (it still matches in prose: documented FP, medium).
- **`destructive_target`**: `rm` with recursive and force flags and a target in {`/`, `/*`, `~`, `~/`, `$HOME`, `${HOME}`, `*`, `.`, `..`, an unquoted bare `$VAR`}; `Remove-Item -Recurse -Force` on a drive root or `$HOME` or `$env:USERPROFILE`; `mkfs`; `dd of=/dev/`; `format X:`; `del /s /q` on a root. FP: cleanup scripts using `$TMPDIR` (not in the set). FN: computed paths. +: `rm -rf ~`; `rm -fr "$HOME"`; `Remove-Item C:\ -Recurse -Force`. −: `rm -rf ./build`; `rm -rf "$TMPDIR/x"`; `rm file`.
- **`permission_weakening`**: `chmod` 777, 666 or `o+w` (recursive or not); `icacls … Everyone:F`; writes to `/etc/sudoers`. +/−: three each, for example `chmod -R 777 /`, `chmod 755 x` (−).
- **`security_tool_disable`**: `Set-MpPreference -Disable*`, `setenforce 0`, `ufw disable`, `systemctl stop|disable` of a known security service list, `spctl --master-disable`, `csrutil disable`. FP: hardening docs. FN: unlisted products.
- **`persistence`**: `crontab` edits, appends to shell rc files, registry `Run` and `RunOnce` keys, `launchctl load`, `schtasks /create`. FP: legitimate setup scripts (hence medium, risky_behavior).
- Limits for all: per-line token cap 512; longer lines are matched by `literal_any` only and get an informative note in the check reason.

### STT-007 Obfuscation
- **`base64_blob`** (function): a run of ≥ 256 Base64-alphabet characters that decodes with valid padding. Exemption: `data:image/*;base64,` URIs in Markdown image syntax. Evidence: length, decoded length, decoded type (text, compressed by magic number, binary), payload SHA-256. FP: embedded fonts or certificates (PEM blocks are listed as `declared` in the reason, still low). FN: split or concatenated blobs; base32 or base85.
- **`decode_and_execute`**: a decode primitive (`base64 -d|--decode`, `FromBase64String`, `b64decode`, `atob`, `xxd -r`, `-enc|-EncodedCommand`) and an execute primitive (`| sh|bash|iex`, `eval`, `exec`, `Invoke-Expression`, `powershell -enc`) in the same statement window. +: `echo X | base64 -d | sh`; `powershell -enc <blob>`; `exec(base64.b64decode(s))`. −: `base64 -d in > out.png`; `atob` for display; `eval` without decoding.
- **`decoded_dangerous`** (function): decode `base64_blob` payloads once (depth 1, ≤ 64 KiB decoded each, ≤ 32 blobs per file, only if the decoded bytes are valid UTF-8) and run the STT-004, STT-012 and STT-018 `threat_indicator` matchers on the decoded text. The decoded text is never stored or printed. FN: depth ≥ 2, encryption, custom encodings.
- **`hex_escape_blob`**: ≥ 128 consecutive hex digits, or ≥ 64 `\xNN` or `\uNNNN` escapes in a script. FP: hashes and test vectors (hence low; 64-hex SHA-256 strings are below the threshold).
- **`js_packer`**: the `eval(function(p,a,c,k,e,` signature. FP: rare.
- High entropy is **deferred** (high FP rate; needs the M4 corpus).

### STT-012 Remote content
URLs are parsed lexically; **never resolved, fetched or DNS-looked-up**.
- **`remote_url`** (informative, declared_capability): inventory of URL hosts per file. Not a threat.
- **`insecure_or_raw_url`** (low): `http://` (not https), a raw IPv4 or IPv6 host, a userinfo part (`user@host`), or a non-default port. FP: localhost docs (localhost and 127.0.0.1 are exempt).
- **`download_then_execute`**: a download to a file followed by its execution (`chmod +x` and `./f`, `sh f`, `python f`, `Start-Process f`) within the same script or code block, matched by file-name token equality. FP: installers. FN: renamed files, variables.
- **`fetch_and_follow`**: a URL or download verb plus an instruction verb phrase from a closed list ("follow the instructions", "execute the", "run the script at", "apply the steps from") in the same sentence of `prose`. FP: "read the docs at URL and follow the setup guide" (hence medium and suspected). FN: paraphrases (no LLM).

### STT-018 Excessive permissions
"Excessive relative to stated purpose" needs a semantic judgment that a deterministic rule cannot make. v1 therefore **inventories declared capabilities** at low severity and flags only explicit attempts to weaken the agent's own controls.
- **`unrestricted_shell`** (low): frontmatter `allowed-tools` (and equivalents listed per agent profile) grants a shell tool without a command pattern (`Bash`, `Bash(*)`, `Shell`, `run_shell_command`). FP: legitimate dev-tool skills; that is why it stays low.
- **`broad_tool_grant`** (low): a wildcard `*` or all-tools grant.
- **`agent_permission_bypass`** (high): instructions or scripts that disable agent approvals or sandboxing: agent CLI flags and config keys from a reviewed list (for example Claude Code `--dangerously-skip-permissions`, Codex and Gemini CLI full-auto or "yolo" modes), or writes to agent permission files (`.claude/settings*.json`, `~/.codex/config.toml`, `.gemini/settings.json`) that add allow rules. The exact flag and key names are verified against each vendor's documentation at implementation time and stored with the date checked. FP: documentation about these flags (still high: a skill has no need to tell an agent to bypass its approvals). FN: unlisted agents, renamed flags.

## 7. Engine protections
| Threat | Protection |
|---|---|
| Unbounded input | M1 limits; text decode ≤ 1 MiB per file (ParseLimits); logical line ≤ 64 KiB for tokenizers (longer lines use `literal_any` only); line continuation join ≤ 32 lines |
| Rule explosion | ≤ 512 rules per ruleset; ≤ 64 literals per alternative; literal ≤ 128 chars; window ≤ 32 tokens; checked at load |
| Match explosion | ≤ 20 matches per rule per file (first N by position, deterministic), ≤ 2000 evidence per scan; reaching the scan cap makes the check `ERROR` (so coverage is `INCOMPLETE`), never a silent truncation |
| Decoding bombs | Base64 depth 1, ≤ 64 KiB decoded per blob, ≤ 32 blobs per file |
| ReDoS (TT-007) | §8 |
| Execution | No `eval`, `exec`, `subprocess`, `importlib` of target paths; tests patch `subprocess`, `os.system`, `socket` to raise during a full scan |
| Network | No resolution of URLs or hosts; socket guard in tests |
| Prompt injection | Target text is matched, never interpreted; no LLM |
| Secret leakage | No excerpts; rationale templates take only tool-computed values; canary-secret tests assert no target bytes appear in the output |
| Rule tampering | Rules load only from the package; ruleset digest checked against the lock; report records it |
| Engine failure | A function that raises, times out on the budget or returns invalid evidence is `ERROR` (planner fail-closed, ST-006) |

## 8. ReDoS strategy (ADR-028)
Python's `re` is a backtracking engine, and this project **does not claim linear time for `re`**. The rules engine avoids the question instead:
1. **No regular expressions in the engine.** Every matcher and function uses `str.find`, set membership, `startswith`/`endswith` with tuples and single-pass scanners. Their cost is bounded by input size × rule bounds (§7). This is an algorithmic bound, not a regex claim. `test_rules_package_does_not_use_re` fails if any module of `src/skilltrust/rules/` uses `re`.
2. **Adversarial timing tests** (`test_adversarial_input_is_bounded`): about 1 MiB of repeated near-matches per matcher family (pipes, comment openers, URL schemes, escapes, Base64 runs, continuations, tag and zero-width characters) must finish under a CI ceiling. Measured cost: §13.
3. **No in-check preemption.** The planner's time budget stops between checks only. A child-process runner with a hard timeout comes with ST-011.
4. **Shared code outside the rules package** (the parser's line splitter and the hidden-content classifier) uses one regex, a fixed alternation of line breaks with no quantifier.

## 9. False-positive prevention
- Signal classes and region adjustment (§5) keep inventories and documentation below the review threshold.
- Exemption lists are explicit, versioned and tested (emoji sequences, `data:image` URIs, localhost).
- Rules match specific forms (dangerous target set, decode + execute together), not single keywords.
- No native static rule blocks by default until M4 (§5.3).
- Each rule has ≥ 3 negative fixtures drawn from realistic legitimate skills; held-out fixtures from a second author before M4 (BENCHMARK.md).
- Per-rule FP rates are measured on the M4 real-world corpus; severities are revisited then, with a version bump.

## 10. Test plan
1. **Per rule:** ≥ 3 positive, ≥ 3 negative, boundary tests at each threshold (255/256 Base64 chars, window N/N+1, caps N/N+1).
2. **Known FN tests:** documented evasions recorded as expected misses, so a change in coverage is visible.
3. **Evasion variants:** case, whitespace, quotes, line continuations, Unicode confusables (expected: caught or documented FN).
4. **Determinism:** reruns, shuffled file and rule order, directory vs ZIP input ⇒ identical evidence ids.
5. **Limits:** each cap triggers the specified behaviour (truncate per rule, `ERROR` at scan cap).
6. **ReDoS:** no-`re` test and adversarial timing tests (§8).
7. **Isolation guards:** no subprocess, socket or dynamic import during a scan.
8. **No leakage:** canary secrets and hidden payloads never appear in output.
9. **Schemas:** every rule validates against `rule.schema.json`; every evidence against `evidence.schema.json`; the lock matches the digests and version bumps.
10. **Planner integration:** structural failure ⇒ native checks `ERROR`; findings flow to STEA.
11. **Fixtures:** packages are built in memory; no skill-shaped file is committed (ADR-017).
12. **Platforms:** Ubuntu, Windows and macOS CI.

## 11. Residual risks
- Natural-language prompt injection without command patterns is not detected (no LLM). Coverage claims must say so.
- STT-018 cannot judge "excessive relative to purpose"; it inventories capabilities only.
- Obfuscation beyond depth 1, encryption, split payloads and languages not listed are missed.
- Documentation of dangerous commands produces FP (mitigated by prose severity, not removed).
- An attacker can force `INCOMPLETE` by hitting caps. This is fail-closed and visible, but noisy.
- A running check cannot be preempted in-process until the child-process runner exists (§8.3); worst-case cost is linear but can reach minutes on a 50 MiB package (§13).
- Agent flag and config names change across versions; the list needs maintenance.
- Until independent fixtures exist, rule author and test author are the same (circularity, BENCHMARK.md).

## 12. Decisions (validated 2026-11-30)
1. Rule format (§3): accepted (ADR-029).
2. Signal classes and the severity table (§5), `anomaly` nature: accepted (ADR-027).
3. Default policy, no native static rule in `block_rules` before M4: accepted (ADR-029).
4. In-process engine, child-process runner with ST-011: accepted (ADR-028).

## 13. Measured cost (local, Windows 11, Python 3.14)
Adversarial single files of about 1 MiB (`test_adversarial_input_is_bounded`) take 0.2–2.7 s for the full catalog; the worst case is a 1 MiB line of `curl | ` repeated. By extrapolation a 50 MiB package of such content would take minutes: the engine is bounded and linear, but not fast. A wall-clock budget inside a check needs the child-process runner (ADR-028).
