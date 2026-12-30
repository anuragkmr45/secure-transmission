---
title: Current frontend quality aggregate at 9c75a5a
status: evidence
scope: Dockerized frontend, BFF custody, build, lint, scans, and browser/API/mock contracts
owner_role: QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: GA-INSTALL-002;GA-MAT-010;NFR-AIR-001
related_adrs: ADR-0027;ADR-0029
---

# Current frontend quality aggregate

Evidence:

- Source commit: `9c75a5a1e32734519106ea04216743905fb302f1`.
- Commands: `make frontend-quality-image` and `make frontend-quality-all`.
- The first image command failed closed because the approved local PostgreSQL
  fixture was absent. The fixture was restored from the retained local ARM64
  bundle archive `.hexdns-airgap-work/frontend-quality-image-bundle-b72c9dc/images/postgres.tar`,
  whose SHA-256 is `ee9afc3e979cadb6dd61daff2050e57d15a269d7d460c2fff0a35d9c69421372`.
  Its loaded identity was `postgres:16-alpine`, image ID
  `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56fddf30ffc07777`,
  platform `linux/arm64`.
- `make frontend-quality-image` then passed: Manager image
  `sha256:9917bd1688f56f97a5d604e6711c1bfcd8b93710af76c50470215ecdeee802b5`
  and quality image
  `sha256:8671b155f9aca46ffe41a495a63a81f992d51e412c610c4d141db08f6ed15059`.
- Aggregate run `t0395-9c75a5a1-51439` passed PostgreSQL BFF custody 16/16,
  BFF/OIDC/TLS coverage 108/108, build, lint (196 files, 0 errors, 16
  warnings), artifact/browser scans, and browser/API/mock contracts 144/144
  with zero skipped, flaky, or unexpected tests.
- Retained evidence:
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-9c75a5a1-51439.json`
  SHA-256 `a0c448a151b3c56fca1ae13b505557e18ca7f30d95dc9774d1f34ecefedf55a6`.
  The evidence binds source SHA `9c75a5a1e32734519106ea04216743905fb302f1`,
  source fingerprint `497d511534e14509b0a92b6ffd78c8b05141f0bb364169a23272f11971990387`,
  product version `0.22.0-rc3`, and platform `linux/arm64`.
- Exact cleanup passed: zero project containers, networks, volumes, runner
  containers, transient run root, and unchanged source.

Limitations:

- This is same-daemon ARM64 evidence. Broad browser UAT remains gated by the
  repository's explicit `make test-uat` blocker.
- Clean-target `HDNS-T0398`, independent egress attestation, production PKI
  lifecycle, multi-replica/failover acceptance, release provenance, and GA
  remain open. This run does not change those statuses.
