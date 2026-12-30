---
title: Current API-token password-reset principal QA at a3ecbef
status: current-source evidence
source_sha: a3ecbefa850206d7c483335506224cc87215643f
scope: Local-user password-reset authentication principal boundary
owner_role: Security Engineer
last_reviewed_sha: a3ecbefa850206d7c483335506224cc87215643f
last_reviewed_date: 2026-07-20
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/LOCAL_PASSWORD_RESET_PRINCIPAL_QA_CURRENT_EBECEFA_EVIDENCE.md
related_requirements: GA-IDENTITY-004;NFR-SEC-002
related_adrs: ADR-0029
---

# Current API-token password-reset principal QA

## Result

`make lab-password-reset-principal-qa` passed at current committed source
`a3ecbefa850206d7c483335506224cc87215643f` in isolated project
`hexdns_b0038_a3ecbefe_1784531345_38961` across all 41 migrations.

## Evidence

Evidence:

- Retained JSON:
  `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-a3ecbefe-1784531345-38961.json`
- JSON SHA-256:
  `75fc8f49991825fab9b182d9132d784076ef350af4eb4254e1f3ff5592c35fb0`
- A security-scoped API token received `403` before target lookup or body
  decoding; the attempted replacement password did not authenticate (`401`),
  while the original target password remained valid (`200`).
- A deliberate human reset succeeded (`200`); the original target password
  then failed (`401`) and the replacement authenticated as the exact target
  user (`200`). Existing reset and parallel sessions were revoked (`401`).
- Machine inventory remained available (`200`), persisted state was
  `users=1|tokens=1|denial_audits=1|reset_audits=1`, and
  `sensitiveOutputExposure=false`.
- The harness removed its labeled containers, networks, and volume; exact
  cleanup passed.
- Pinned fixtures: Manager
  `sha256:4db1b8b205aa7ec5aebb37cb07cc422148e23c84c3700b9cbf6ef070af94d40e`,
  PostgreSQL
  `sha256:7ae1143a9f249af815f056751a122a86d7e44ddce0926f2b227e3d5c434444f4`,
  and QA image
  `sha256:82fd0d3beb9b5e69d206e1dabc85c6c64c1229c511a06ded99cae131ca2e99a7`.
- Source fingerprint: `e459ac82197363220b6db6dd0e3a5d87ba0e05dc1e1ea39c44e607b3dbe52c45`.

## Limits

This is same-daemon ARM64 QA. It does not prove an independent
security-administrator UAT ceremony, production recovery procedure,
multi-replica identity continuity, clean-target `HDNS-T0398`, release
provenance, or GA. The implementation remains protected by
`requireHumanPrincipal` before reset body decoding and target lookup; this
evidence does not broaden API-token permissions or change password-recovery
ownership.
