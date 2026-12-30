---
title: HexDNS current frontend quality aggregate evidence at 4bfc052
status: evidence
scope: Dockerized frontend BFF/session, build, lint, browser/API/mock contract, and cleanup verification
owner_role: QA Lead
last_reviewed_sha: 4bfc0521924fa88e03f351db2396df7e0d060c8a
last_reviewed_date: 2026-07-20
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_EBE8715_EVIDENCE.md
related_requirements: GA-CONTRACT-001;PRD-UX-002
related_adrs: ADR-0029;ADR-0030
---

# Current frontend quality aggregate

## Result

The authorized `make frontend-quality-image` followed by
`make frontend-quality-all` passed at committed source
`4bfc0521924fa88e03f351db2396df7e0d060c8a`.

Evidence:

- Run: `t0395-4bfc0521-60939`
- Retained artifact: `.hexdns-airgap-work/frontend-quality-evidence/t0395-4bfc0521-60939.json`
- Artifact SHA-256: `58ef1a14947649b5634b995899b7f9cc762b148c4b68da0a88bbf65628835579`
- Source fingerprint: `cbf675bf32c9f92ad6922b3c85cdf4bf160872aa8c0361ff03f708638d78ad19`
- Platform: `linux/arm64`; Docker Engine `29.5.3`; product version `0.22.0-rc3`
- PostgreSQL BFF custody: `16/16`
- BFF/OIDC/TLS server tests: `108/108`
- Browser/API/mock contracts: `146/146`, skipped `0`, flaky `0`, unexpected `0`
- Client and SSR builds: pass; lint: `196` files, `0` errors, `16` warnings
- Artifact, browser-secret, and browser-artifact scans: pass
- Version parity: pass
- Cleanup: `0` project containers, networks, volumes, and runner containers;
  source unchanged; transient run root removed

The aggregate includes the browser bearer boundary: API-mode browser requests
use the opaque BFF session and do not store or send Keycloak/Manager bearer
tokens. Mock role persistence remains isolated to mock mode.

## Fixture provenance

The supported image target explicitly approved the local linux/arm64
`postgres:16-alpine` fixture before the aggregate ran:

- PostgreSQL: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`
- Manager fixture: `sha256:301a4a900107474a84ae772f008ce750cc8ef96eab9d8c4ed0436f1d6ec5d55d`
- Frontend quality image: `sha256:4972642312a2a84edf7de975832396352c06494a5fd6201cfcc3378fd55056bc`

## Scope limits

This is same-daemon ARM64 evidence. It does not prove the clean-target and
independent-egress qualification in `HDNS-T0398`, broad Dockerized browser
UAT, independent role UAT, production PKI or certificate lifecycle,
multi-replica failover, release acceptance, or GA readiness. The broader lab
regression run at the same source is not relabeled here; it previously stopped
at the frontend fixture approval precondition before this image approval.
