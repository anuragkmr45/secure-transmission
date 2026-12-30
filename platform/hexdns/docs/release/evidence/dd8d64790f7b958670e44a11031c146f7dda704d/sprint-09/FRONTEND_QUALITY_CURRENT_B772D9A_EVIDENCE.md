---
title: Current frontend quality aggregate at b772d9a
status: evidence
scope: BFF custody, frontend build/lint, browser API/mock contracts, and artifact scans
owner_role: Frontend Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: GA-SEC-001;GA-SEC-002;NFR-SEC-001;NFR-REL-002
related_adrs: ADR-0024;ADR-0025
---

# Current frontend quality aggregate

Evidence:

- Source commit: `b772d9ad68906d930920fba0468d9eeaf8390c1a`.
- Commands: `make frontend-quality-image` and `make frontend-quality-all`.
- Retained run: `t0395-b772d9ad-85213`.
- Evidence JSON: `.hexdns-airgap-work/frontend-quality-evidence/t0395-b772d9ad-85213.json`.
  SHA-256: `5f0bc2ac69fe75bc27f6764f586fb63418e98ceb2a9ed87c4f292c32a8e0ede6`.
- PostgreSQL BFF custody passed `16/16`; BFF/OIDC/TLS unit coverage passed
  `108/108`; browser/API/mock contracts passed `144/144` with zero skipped,
  flaky, or unexpected tests.
- Client and SSR builds, artifact/browser-secret scans, and source stability
  passed. Lint covered 196 files with zero errors and 16 warnings.
- The run used the pinned `linux/arm64` quality image
  `sha256:8671b155f9aca46ffe41a495a63a81f992d51e412c610c4d141db08f6ed15059`,
  Manager image
  `sha256:9917bd1688f56f97a5d604e6711c1bfcd8b93710af76c50470215ecdeee802b5`,
  and PostgreSQL image
  `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
- Cleanup passed with zero project containers, networks, and volumes; source
  remained unchanged and the transient run root was removed.

Evidence paths:

- `scripts/quality/frontend-docker.sh: approve-postgres-image, build-manager-image, build-image` — pinned image approval/build flow.
- `scripts/quality/frontend-quality-entrypoint.sh` — Dockerized build, lint,
  contract, artifact scan, and evidence orchestration.
- `hexdns-console/server/bff-session.test.mjs:1792-1907` — OIDC cookie and
  server-side token-custody assertions.
- `hexdns-console/server/bff-session-postgres.test.mjs` — encrypted shared
  PostgreSQL session custody and refresh/rotation coverage.
- `hexdns-console/e2e/specs/bff-browser-session-contract.spec.ts` and
  `hexdns-console/e2e/specs/bff-keycloak-session-security.spec.ts` — browser
  bearer-free BFF boundary.

Limitations:

- This is same-daemon ARM64 evidence, not the clean-target qualification
  required by blocked `HDNS-T0398`. It does not prove independent egress
  denial, broad browser UAT, production identity/PKI lifecycle, failover, or
  release/GA readiness.
- Build output retains normal warnings: 16 lint warnings and bundler chunk/
  unused-import notices. No lint errors or contract failures occurred.
