---
title: Current frontend quality aggregate evidence after role-matrix cold-start correction
status: current-source evidence
source_sha: 7fb0d5c16c2ca4f16b34473b7c4294b768b0a0b3
scope: Dockerized frontend build, BFF custody, browser/API/mock contracts, lint, artifact scans, and isolated cleanup
---

# Current frontend quality aggregate evidence

## Result

The authorized `make frontend-quality-image` and `make frontend-quality-all`
commands passed at committed source
`7fb0d5c16c2ca4f16b34473b7c4294b768b0a0b3`. The earlier role-matrix cold
hydration timeout was corrected with a test-scoped, bounded 90-second page
hydration budget and a 240-second aggregate test budget. The hydration marker
and restricted-action assertions remain mandatory; no retry or skip was added.

## Evidence

Evidence:

- Run `t0395-7fb0d5c1-59704` passed on linux/arm64 with Docker Server
  `29.5.3` and product version `0.22.0-rc3`.
- PostgreSQL BFF custody passed `16/16`; BFF/OIDC/TLS server tests passed
  `108/108`.
- Client/SSR builds, browser artifact and secret scans, and lint passed. Lint
  covered 196 files with zero errors and 16 warnings.
- Browser/API/mock contracts passed `144/144` with zero skipped, flaky, or
  unexpected tests. The corrected role-matrix test completed in 26.5 seconds.
- The retained JSON is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-7fb0d5c1-59704.json`
  with SHA-256
  `67c1d695431177ea32523cf1b0fc5f0a7c86e512c99f51788847b898d85de720`.
  It records source fingerprint
  `8134ed9ae8ac0207dd29222891ce7333fab52aaca6658f79757d9d777038c784`,
  source stability, exact cleanup, and the image digests:
  Manager `sha256:9917bd1688f56f97a5d604e6711c1bfcd8b93710af76c50470215ecdeee802b5`,
  quality `sha256:fa52ef7714bcbfbe0f311470e7dec30c0f9fd4376f367878e5af669775658f20`,
  PostgreSQL `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.

## Limits

This is same-daemon linux/arm64 contract evidence. It does not qualify the
clean-target ARM64 `HDNS-T0398` gate, independent egress denial, broad role UAT,
production identity/PKI/certificate lifecycle, failover/PITR, release
provenance, or GA. The build emitted ordinary bundle-size and dependency
warnings; none caused a quality failure.
