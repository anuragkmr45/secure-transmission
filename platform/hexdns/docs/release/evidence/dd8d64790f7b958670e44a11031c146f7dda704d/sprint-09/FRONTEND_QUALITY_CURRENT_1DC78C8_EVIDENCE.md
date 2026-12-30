---
title: Current frontend quality evidence after ACME token-scope correction
status: current-source evidence
source_sha: 1dc78c85f2a3d7dbbfe5e779eae98ed137f33cb5
scope: Dockerized console build, BFF/session security, browser/API/mock contracts, and artifact scans
---

# Current frontend quality

## Result

The authorized `make frontend-quality-image` and
`make frontend-quality-all` runs passed at source
`1dc78c85f2a3d7dbbfe5e779eae98ed137f33cb5`.

## Evidence

Evidence:

- Run `t0395-1dc78c85-99617` passed PostgreSQL BFF custody `16/16`,
  BFF/OIDC/TLS `108/108`, client and SSR builds, artifact/browser-secret
  scans, lint across 196 files with zero errors and 16 warnings, and
  browser/API/mock contracts `144/144` with zero skipped, flaky, or unexpected
  tests.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-1dc78c85-99617.json`
  with SHA-256
  `debc4f9fa6ef8f7dcf17a5b4bf5f35938b8b2eb267665fac43f574eb2d3858e7`.
- Source fingerprint is
  `282d3c2b2b6aca585fc2327f96b0e0aa0d1c41f6bca5b62955898e1b65624646`.
  Approved fixture images were Manager
  `sha256:4c134b88dba8d0780683e1da8396f15921c24f5cf0c91fe6e4e9bb955c82648f`,
  frontend quality
  `sha256:ca1427f7cb606250d37f7ecb7f007b9cc0b7141781a0d4c8b13c2d9d3e873e06`,
  and PostgreSQL
  `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
- Exact source stability and run-owned Docker cleanup passed.

## Limits

This is same-daemon ARM64 evidence. It does not prove clean-target
`HDNS-T0398`, independent egress attestation, broad UAT, production identity
or certificate lifecycle, failover/PITR, release provenance, or GA.
