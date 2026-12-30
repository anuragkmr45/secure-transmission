---
title: Frontend quality aggregate after durable Agent activation
status: same-daemon-arm64-evidence
scope: Current-source frontend/BFF build, security, browser contract and cleanup aggregate
owner_role: QA Lead
last_reviewed_sha: 483aeba
last_reviewed_date: 2026-07-19
supersedes: [FRONTEND_QUALITY_5AB18A9_EVIDENCE.md]
related_requirements: [NFR-SEC-002, NFR-OPS-001, GA-CONTRACT-001]
related_adrs: [ADR-0029]
---

# Frontend quality aggregate at `483aeba`

## Result

The authorized `make frontend-quality-image && make frontend-quality-all` run
completed successfully at exact source
`483aebadc7693f41d5a5f000b617dd4f65450679` on the shared Docker
`linux/arm64` daemon.

Evidence:

- Retained JSON:
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-483aebad-27343.json`
- Evidence JSON SHA-256:
  `b3e766a373627557c702e23cec08055b90e6d524d2a19b7a96c28379246bf0e5`
- Runner: `t0395-483aebad-27492-12113`
- Docker Server: `29.5.3`
- Manager image:
  `sha256:c2c2b3a391bfe5521d8070eef29e6023620226c8a00a7236dbaadd2c7f147ec3`
- Frontend quality image:
  `sha256:b50026a33dc58da54aeeeb018845edd8fbe10ff0121f2d94d2c6d82b920d35cd`
- PostgreSQL image:
  `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`
- Frontend source fingerprint:
  `7022f9cf35ae4a53cf8eb46387103ac2519f803f939ff297a8ae1df6459cb52a`
- Context SHA-256:
  `911cf1c4f1a67e801c17225e720cbc83538711ea9e554c5c45358b7c05db1f1e`

The run passed:

- BFF PostgreSQL custody: 16/16.
- Browser/API/mock contracts: 144/144, zero skipped, flaky or unexpected
  results.
- Client/server build, artifact scan and secret scan.
- ESLint: 194 files, zero errors, 16 warnings.
- Exact cleanup: zero project containers, networks and volumes; zero runner
  containers; source unchanged; transient run root removed.

## Boundary

This is same-daemon ARM64 evidence. It is not the clean-target
`HDNS-T0398` qualification: the required initially empty disposable daemon,
independent fixture manifest and public-egress-denial attestation remain
unavailable. It does not prove production identity-provider lifecycle,
independent role UAT, DNS fleet convergence, Agent serving continuity or
workload certificate issuance. Browser authentication remains BFF-only: the
browser receives only the hardened opaque session cookie while Keycloak and
Manager tokens remain server-side.
