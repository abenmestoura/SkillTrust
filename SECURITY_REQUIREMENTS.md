# Security requirements

Tool threat ids (`TT-NNN`) refer to THREAT_MODEL.md.

## Execution and network
- Execution and network are denied by default; acquisition happens only on explicit request.
- Never run target scripts, install target dependencies or obey target instructions.

## Intake
**Reject:**
- traversal and absolute paths, including drive letters and UNC/`\\?\` prefixes;
- symlinks, junctions and reparse points, device files;
- backslash separators;
- `:` (NTFS alternate data streams), Windows reserved names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, `COM¹`–`COM³`, `LPT¹`–`LPT³`, `CONIN$`, `CONOUT$`, with any extension, case-insensitive, ignoring spaces before the first dot);
- the other characters Windows cannot store in a name: `<`, `>`, `"`, `|`, `?`, `*`;
- trailing dots or spaces;
- control and bidi characters;
- duplicate paths, and collisions under `NFC(casefold(NFC(path)))`, checked on every parent directory and between files and directories.

These rules apply on every OS (ADR-008).

**Hardlinks:**
- **Directory intake:** read the bytes once into the snapshot, so TOCTOU is neutralized; record the hardlink as a signal rather than failing.

**ZIP archives** — reject:
- duplicate entry names;
- local/central header mismatches;
- overlapping entries;
- encrypted entries;
- non-allowlisted compression methods (store, deflate);
- any ZIP64 structure (sentinel values, ZIP64 extra fields or EOCD records): it is never needed within the limits, so it is rejected outright (ADR-022);
- unexpected leading data, gaps between entries, data between the central directory and the EOCD, and trailing data: local records must tile the archive exactly;
- more than one plausible EOCD record, or an EOCD signature inside the archive comment;
- multi-disk archives;
- an ambiguous data descriptor (both the 12- and 16-byte forms match);
- non-ASCII names without the UTF-8 flag, invalid UTF-8 names, and Info-ZIP Unicode Path fields that disagree with the name;
- symlink, device, FIFO or socket entries (Unix mode bits), Windows reparse-point entries, and entries whose directory/file type is ambiguous;
- deflate streams that do not end exactly at the declared size, or whose CRC does not match.

The archive itself is bounded by `max_total_bytes`. Declared sizes are checked against the limits before decompression, and decompression output is capped at the declared size. The compression ratio is checked per entry. Archive comments are allowed but ignored.

Nested archives are opaque blobs and produce a finding. They are never expanded.

**Bounds** (policy `limits`; defaults):
- 2,000 files;
- 5 MiB per file;
- 50 MiB total;
- compression ratio ≤ 100;
- path ≤ 1,024 bytes;
- depth ≤ 32;
- 60 s wall time;
- directory entries (files and directories) ≤ 2 × `max_files`, so empty-directory trees are bounded too.

On Windows every reparse point is rejected, including cloud-storage placeholders and deduplicated files (fail closed).

Enforce actual bytes while streaming and fail closed. A target-induced failure produces an STT-024 finding (ADR-013).

## Parsing
- **YAML frontmatter:** in-house strict YAML subset (ADR-024), no YAML library. Rejected: duplicate keys, anchors/aliases, tags, directives, document markers, flow mappings, complex or quoted keys, empty (null) values, multi-line plain or quoted scalars, inline comments, tabs, U+0085/U+2028/U+2029 and other control characters, and plain scalars that YAML 1.1 or 1.2 could resolve to a non-string (`yes`, `on`, `y`, `null`, `~`, numbers, dates, `<<`). Nesting depth 2. Limits: SKILL.md 1 MiB, frontmatter 64 KiB. Delimiters are exact `---` lines.
- **Known fields:** `name` and `description` required; `name`, `description`, `license`, `compatibility` are strings; `allowed-tools` is a string or a list of strings; `metadata` maps to strings. Unknown fields are kept as data.
- **Location:** exactly one root `SKILL.md` (case-insensitive match); a non-canonical name or nested `SKILL.md` files are recorded as signals.
- **Encoding:** strict UTF-8, BOM recorded.
- **Hidden content:** invisible Unicode (tag characters, zero-width, bidi controls, variation selectors, other invisible, format and private-use characters, control characters) and HTML comments, including unterminated ones, are inventoried as data (STT-021) with line/column positions and code points only, never the hidden text. Line breaks are CRLF, CR or LF only.

## Rules and output
- Native regexes use a reviewed subset with bounded input and a per-check time budget (TT-007).
- No shell interpolation.
- Text derived from the target is escaped for terminal, HTML and SARIF (TT-008).
- Excerpts are off by default; when enabled, they are redacted (TT-009).
- No telemetry by default.

## Adapters (M3)
- Fixed executable paths, minimal environment, read-only input, timeouts.
- Memory and CPU limits where the OS allows (ADR-008).
- Never claim subprocess isolation is a sandbox.

## Optional LLM (post-MVP)
- It receives untrusted data only, with no tools and no secrets.
- Its output never sets `confirmed`.
- Remote transfer requires explicit consent.

## Supply chain (TT-015)
- Dependencies are hash-pinned and licenses reviewed (LICENSES.md).
- CI actions are pinned by commit SHA, with read-only token permissions and no `pull_request_target`.
- Releases will be signed (M5).

## Deferred
- Dynamic testing waits for a reviewed isolation architecture.
- Public hosting requires a separate threat model and SSRF controls.
