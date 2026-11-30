# Security policy

## Status

SkillTrust is pre-alpha. No release is supported and no version is production-ready.
SkillTrust does not certify skills and never asserts the absence of vulnerabilities.

## Reporting a vulnerability

Report vulnerabilities in SkillTrust itself privately through the repository's
GitHub Security Advisory channel ("Report a vulnerability") once the public
repository exists. Do not open public issues, pull requests or discussions
containing exploit details before a fix is released.

Please include: affected version/commit, impact, reproduction steps using inert
inputs, and any suggested remediation.

## Scope

In scope: intake/parsing flaws (path traversal, archive bombs, parser
differentials), report injection, redaction failures, determinism/integrity
breaks, CI and release supply chain.

Out of scope: a skill that SkillTrust failed to flag (report it as a detection
gap issue, with an inert fixture), and findings in third-party scanners (report
upstream).

## Handling of hostile samples

Never submit live malware, live secrets or executable payloads. Fixtures must be
inert, licensed, and follow `tests/fixtures/README.md`.
