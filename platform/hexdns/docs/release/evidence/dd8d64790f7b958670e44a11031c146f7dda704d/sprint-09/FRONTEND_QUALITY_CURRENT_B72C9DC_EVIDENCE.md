---
title: Frontend quality aggregate at b72c9dc
status: evidence
scope: Current-head Dockerized frontend image, BFF custody, and browser contract quality
owner_role: QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-20
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_EA1DCC5_EVIDENCE.md
related_requirements: GA-MAT-010;GA-IDENTITY-004
related_adrs: ADR-0029
---

# Current frontend quality aggregate

Evidence:

- Commands: `make frontend-quality-image` and `make frontend-quality-all`
- Source commit: `b72c9dc83b0de28cf22a69377dac54902a5442df`
- Run: `t0395-b72c9dc8-34859`
- Runtime: Docker Engine `29.5.3`, `linux/arm64`
- Fresh PostgreSQL BFF custody: `16/16`
- BFF/OIDC/TLS focused tests: `108/108`
- Browser/API/mock contract: `144/144`; skipped `0`, flaky `0`, unexpected `0`
- Client and SSR builds: passed
- Browser artifact and secret scans: passed
- Lint: `196` files, `0` errors, `16` warnings
- Manager image: `sha256:9917bd1688f56f97a5d604e6711c1bfcd8b93710af76c50470215ecdeee802b5`
- Frontend quality image: `sha256:8671b155f9aca46ffe41a495a63a81f992d51e412c610c4d141db08f6ed15059`
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56fddf30ffc07777`
- Retained JSON: `.hexdns-airgap-work/frontend-quality-evidence/t0395-b72c9dc8-34859.json`
- Retained JSON SHA-256: `5c4cde44cf22651674cfb2ede5d361a45f41d146544cac7d90cc8a7f7c9e6878`
- Source fingerprint: `497d511534e14509b0a92b6ffd78c8b05141f0bb364169a23272f11971990387`
- Exact cleanup: zero project/runner containers, networks, and volumes; source unchanged

Limitations:

- This is same-daemon ARM64 evidence only. It does not close clean-target
  `HDNS-T0398`, independent egress attestation, broad browser UAT, independent
  identity UAT, production PKI lifecycle, failover, release, or GA acceptance.
