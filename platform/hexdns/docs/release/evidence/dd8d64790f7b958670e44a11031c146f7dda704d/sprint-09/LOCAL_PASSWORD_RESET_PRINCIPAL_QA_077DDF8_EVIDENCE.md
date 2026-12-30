---
title: Local password reset principal QA at 077ddf8
status: evidence
scope: Dockerized Manager/PostgreSQL security QA for human-only local password reset
owner_role: QA Lead
last_reviewed_sha: 077ddf8bc800252b03ad993f2308cb02281e4059
last_reviewed_date: 2026-07-20
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/LOCAL_PASSWORD_RESET_PRINCIPAL_BOUNDARY_IMPLEMENTATION.md
related_requirements: GA-IDENTITY-004;GA-MAT-010
related_adrs: ADR-0029
---

# B0038 current-source QA

Evidence:

- Command: `make lab-password-reset-principal-qa`
- Run: `b0038-077ddf8b-1784488937-8739`
- Source: `077ddf8bc800252b03ad993f2308cb02281e4059`
- Fresh PostgreSQL migrations: `41`
- Machine reset denial: HTTP `403`
- Original target login after denial: HTTP `200`
- Machine replacement login: HTTP `401`
- Human reset: HTTP `200`
- Original password after human reset: HTTP `401`
- Replacement password login: HTTP `200`
- Existing reset and parallel sessions after reset: HTTP `401`
- Machine inventory: HTTP `200`
- Persisted state: one user, one token, one denial audit, one successful reset audit
- Sensitive output exposure: `false`
- Cleanup: `true`
- Retained artifact: `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-077ddf8b-1784488937-8739.json`
- Artifact SHA-256: `e899d9b96b084892bf7b06c21f950bed8a7ffe7b74d037c7b5660e06cd5743cb`

This proves the bounded current-source Docker QA contract only. Independent
security-administrator UAT, production recovery ceremony, clean-target
`HDNS-T0398`, and release/GA acceptance remain open. The BFF browser boundary
and certificate ownership are unchanged.
