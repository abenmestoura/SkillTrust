# Product experience (target, post-MVP)

Status: **vision, proposed (2026-11-30)**. Nothing here is implemented or scheduled before M6. The MVP stays a local CLI (PROJECT_VISION.md, AGENTS.md).

## Now (MVP, M1–M5)
- Local CLI on a directory or ZIP. Offline. Reproducible JSON report, then SARIF.
- No web UI, no hosted service, no GitHub fetching, no dynamic execution.

## Target flow (M6+)
1. **Premium web UI.** A clean landing page with one input.
2. **Paste a GitHub link.** An explicit `github.com/owner/repo` URL, resolved to a pinned commit (ARCHITECTURE.md, GitHub intake). The secure intake rules of M1 apply unchanged.
3. **Quick report in about 30 seconds.** The static security report: verdict, coverage, findings with evidence. The 30-second figure is a target for typical skill sizes, not a guarantee.
4. **Permanent repository passport.** One page per repository, with one entry per analysed commit or manifest digest. History shows how verdicts, coverage and tool versions changed. The passport records what was checked and by which tool versions; it is not a certification (PROJECT_VISION.md). Schema draft: `docs/deferred/passport.schema.json`.
5. **Token Efficiency tab** (TOKEN_EFFICIENCY_ENGINE.md):
   - L1 static analysis and L2 estimates, available with the quick report;
   - L3 measured benchmarks, shown only when a separate isolated benchmark has run (M7);
   - version and agent comparisons.
6. **Security first.** The security verdict is always the first thing shown. Token efficiency never appears as a security signal or badge.

## Labels the UI must keep
- "Estimate" on every L2 value, "Measured" with run count and date on L3 values.
- "Not a certification" on passports.
- `INCOMPLETE` coverage is shown as prominently as a blocking finding.

## Gates before building any of this
- M2–M5 acceptance criteria passed for the local core.
- GitHub intake design reviewed (ST-014).
- Hosting, abuse and privacy model written (rate limits, no storage of private repositories without consent, retention).
- For L3: isolation design reviewed (M7).
