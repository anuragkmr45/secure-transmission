---
title: Current frontend quality evidence at 791a209
status: evidence
scope: BFF custody, frontend builds, browser/API/mock contracts, artifact scans, lint, and isolated cleanup
owner_role: QA Lead
last_reviewed_sha: 791a209f843c17307a734415cec3f16374987aac
last_reviewed_date: 2026-07-20
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_D8B7DA5_EVIDENCE.md
related_requirements: NFR-SEC-001;NFR-TEST-001;GA-TEST-001
related_adrs: ADR-0029
---

# Current frontend quality

Evidence:

- Branch: `codex/hexdns-v1-architecture-maturity`.
- Source commit: `791a209f843c17307a734415cec3f16374987aac`.
- Docker server: `29.5.3`, `linux/arm64`; product version: `0.22.0-rc3`.
- The explicitly authorized `make frontend-quality-image` and
  `make frontend-quality-all` run completed successfully as
  `t0395-791a209f-12038`. Retained runtime evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-791a209f-12038.json`
  with SHA-256
  `3d1509c89434a916a2372dbf9e88a864bc5c72a033524f53399391fb43f1ee84`.
- PostgreSQL BFF custody tests passed `16/16`; BFF/OIDC/TLS tests passed
  `108/108`. The client and server builds passed, browser artifact and secret
  scans passed, and lint passed across `196` files with `0` errors and `16`
  warnings.
- Browser/API/mock contract coverage passed `144/144` with zero skipped,
  flaky, or unexpected tests. The contract run included the browser-session
  and Keycloak-session checks, which assert that the browser uses an opaque
  cookie and does not store or send bearer tokens.
- Image identities were recorded in the JSON evidence: quality
  `sha256:3b7da7a828eca4aaf5730a41a3d1bc7a22467ede0c7e379ff35fb046fe7e970d`,
  Manager
  `sha256:9917bd1688f56f97a5d604e6711c1bfcd8b93710af76c50470215ecdeee802b5`,
  PostgreSQL
  `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
- The isolated Compose project reported zero project containers, networks,
  and volumes after teardown; the source fingerprint was unchanged and the
  transient run root was removed.

Interpretation:

- This is current-source, same-daemon ARM64 contract evidence. It validates
  the implemented BFF boundary and frontend behavior in the repository's
  controlled fixture environment.
- It does not prove broad independent browser UAT, a clean-target ARM64
  qualification for `HDNS-T0398`, independent public-egress attestation,
  production IdP/MFA or PKI lifecycle, multi-replica failover, release
  provenance, or GA readiness. The repository `make test-uat` guard remains
  intentionally closed for the broad UAT lane.

