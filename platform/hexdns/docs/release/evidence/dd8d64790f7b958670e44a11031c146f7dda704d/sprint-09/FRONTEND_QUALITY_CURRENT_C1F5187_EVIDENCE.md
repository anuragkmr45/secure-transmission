---
title: Current frontend quality aggregate evidence
status: current-source evidence
source_sha: c1f5187ae11d351634b6f3fa2492163a6f92ec0d
scope: Dockerized frontend build, BFF custody, browser/API/mock contracts, lint, artifact scans, and isolated cleanup
---

# Current frontend quality aggregate evidence

## Result

The authorized `make frontend-quality-image` and `make frontend-quality-all`
commands passed at source
`c1f5187ae11d351634b6f3fa2492163a6f92ec0d`. The aggregate completed with exit
code 0 and retained run ID `t0395-c1f5187a-22529`.

## Evidence

Evidence:

- The image phase approved the pinned linux/arm64 PostgreSQL fixture, built the
  Manager fixture (`sha256:9917bd1688f56f97a5d604e6711c1bfcd8b93710af76c50470215ecdeee802b5`),
  and built the frontend quality image
  (`sha256:3b7da7a828eca4aaf5730a41a3d1bc7a22467ede0c7e379ff35fb046fe7e970d`).
- Fresh PostgreSQL BFF custody passed `16/16`; BFF/OIDC/TLS tests passed
  `108/108`. These include server-side encrypted session custody, CSRF,
  refresh/revocation, mTLS, and browser-bearer stripping contracts.
- Client and SSR builds, browser artifact/secret scans, and lint passed. Lint
  covered 196 files with zero errors and 16 warnings.
- Browser/API/mock contracts passed `144/144` with zero skipped, flaky, or
  unexpected tests. The run explicitly covered the opaque-cookie BFF boundary,
  API-mode hard-fail behavior, role/permission contracts, source-freshness
  states, record truthfulness, workflow scheduling, and mock isolation.
- Retained JSON is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-c1f5187a-22529.json`
  with SHA-256
  `051aba0df2ef97d4af56ea5983a0971bed5b22ffbd6c68adfad4be9900bd5e4c`.
  It records source fingerprint
  `82aebc4b50cd4b4113e329192015f0d3b43237217d1b291ec1efc963af4fd680`,
  source SHA, image digests, `sourceUnchanged=true`, and exact cleanup of zero
  project/runner containers, networks, and volumes.

## Limits

This is same-daemon linux/arm64 contract evidence. It does not qualify the
clean-target ARM64 `HDNS-T0398` gate, independent egress denial, broad role
UAT, production identity/PKI/certificate lifecycle, failover/PITR, release
provenance, or GA. The build emitted ordinary bundle-size and dependency
warnings; none caused a quality failure.
