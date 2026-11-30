# Fixture rules (ADR-017)

- Never name a file `SKILL.md`. Use `<case>.SKILL.md.fixture`; the loader maps it back in memory.
- Never create agent auto-discovery directories here (`.claude/`, `.agents/`, `.codex/`, `.cursor/`, `skills/`…).
- Fixtures are inert: no live malware, no live secrets, no working payload endpoints (use `example.invalid`).
- Content likely to trigger antivirus quarantine is stored defanged or base64-encoded, and documented in a sidecar `<case>.meta.json`.
- Each public-source fixture records provenance and license in its sidecar.
- Enforced by `tests/unit/test_repo_hygiene.py`.
