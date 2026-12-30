---
title: Current frontend quality evidence at c1b00733
status: current-source evidence
source_sha: c1b00733ea11d939927243b09dd3c574c2e3cda8
scope: Dockerized frontend build, BFF custody, security contract, and browser/API/mock contract
---

# Frontend quality at `c1b00733`

## Result

The authorized frontend quality aggregate passed against the committed tree.
It exercised the server-side BFF session architecture: Keycloak tokens stayed
server-side and the browser contract remained bearer-free with an opaque,
hardened cookie.

## Evidence

Evidence:

- Run `t0395-c1b00733-17086` passed PostgreSQL BFF custody `16/16` and
  BFF/OIDC/TLS `108/108`.
- Client and SSR builds, browser-artifact/secret scans, and lint across 196
  files passed with zero errors (16 warnings remain informational).
- Browser/API/mock contracts passed `144/144` with zero skipped, flaky, or
  unexpected tests; exact cleanup and source stability passed.
- Source fingerprint:
  `e459ac82197363220b6db6dd0e3a5d87ba0e05dc1e1ea39c44e607b3dbe52c45`.
- Manager image:
  `sha256:4db1b8b205aa7ec5aebb37cb07cc422148e23c84c3700b9cbf6ef070af94d40e`.
- Quality image:
  `sha256:82fd0d3beb9b5e69d206e1dabc85c6c64c1229c511a06ded99cae131ca2e99a7`.
- PostgreSQL image:
  `sha256:7ae1143a9f249af815f056751a122a86d7e44ddce0926f2b227e3d5c434444f4`.
- Retained JSON:
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-c1b00733-17086.json`
  with SHA-256
  `d97eecb522794879b54a2da63c0d8aca2e81ec35bcf62997a6d6755fa0e166f0`.

## Limits

This is same-daemon ARM64 evidence. Broad role-based UAT, clean-target
`HDNS-T0398`, independent egress/role evidence, production identity/PKI
lifecycle, failover/PITR, release provenance, and GA remain open.
