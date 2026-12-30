---
title: HexDNS current frontend quality aggregate evidence at ea1dcc5
status: evidence
scope: Dockerized frontend BFF/session, build, lint, browser/API/mock contract, and cleanup verification
owner_role: QA Lead
last_reviewed_sha: ea1dcc5c42d13b7b781358a5a0987a3f0a851705
last_reviewed_date: 2026-07-20
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_462F86D_EVIDENCE.md
related_requirements: GA-CONTRACT-001;PRD-UX-002
related_adrs: ADR-0029;ADR-0030
---

# Current frontend quality aggregate

## Result

The authorized command `make frontend-quality-all` passed at the exact current
documentation commit `ea1dcc5c42d13b7b781358a5a0987a3f0a851705`.

Evidence:

- Command: `make frontend-quality-all`
- Run: `t0395-ea1dcc5c-96681`
- Retained artifact: `.hexdns-airgap-work/frontend-quality-evidence/t0395-ea1dcc5c-96681.json`
- Artifact SHA-256: `3a994a8f62a5f6cf221bc6b64e2c83fb674fc4ff70ab98ec17f2a51ea19c6753`
- Source fingerprint: `497d511534e14509b0a92b6ffd78c8b05141f0bb364169a23272f11971990387`
- Platform: `linux/arm64`; Docker Engine `29.5.3`; product version `0.22.0-rc3`
- BFF PostgreSQL custody: `16/16`
- BFF/OIDC/TLS server tests: `108/108`
- Browser/API/mock contracts: `144/144`, skipped `0`, flaky `0`, unexpected `0`
- Client and SSR builds: pass; lint: `196` files, `0` errors, `16` warnings
- Artifact and browser-secret scans: pass
- Cleanup: `0` project containers, networks, volumes, and runner containers; source unchanged; transient run root removed

The contract includes the browser bearer boundary: API-mode browser requests
use the opaque BFF session and do not store or send Keycloak/Manager bearer
tokens. Mock role persistence remains isolated to mock mode.

## Scope limits

This is same-daemon ARM64 evidence. It does not prove the clean-target and
independent-egress qualification in `HDNS-T0398`, broad Dockerized browser UAT,
independent role UAT, production PKI lifecycle, multi-replica failover,
release acceptance, or GA readiness.

The explicit `make test-uat` gate was also run at this HEAD and exited `2` with
the repository's documented blocked message because broad Dockerized browser
UAT remains unfinished. The bounded frontend contract is not relabeled as UAT.
