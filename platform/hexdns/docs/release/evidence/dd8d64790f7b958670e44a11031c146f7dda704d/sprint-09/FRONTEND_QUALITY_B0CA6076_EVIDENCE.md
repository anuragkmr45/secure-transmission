---
title: Frontend quality aggregate after Agent staged-configuration custody
status: same-daemon-arm64-evidence
scope: Current-source frontend/BFF build, security, browser contract and cleanup aggregate
owner_role: QA Lead
last_reviewed_sha: b0ca6076
last_reviewed_date: 2026-07-19
supersedes: [FRONTEND_QUALITY_D164C367_EVIDENCE.md]
related_requirements: [NFR-SEC-002, NFR-OPS-001, GA-CONTRACT-001]
related_adrs: [ADR-0029]
---

# Frontend quality aggregate at `b0ca6076`

## Result

The authorized `make frontend-quality-image && make frontend-quality-all` run
completed successfully at source `b0ca6076d2bb94b32d036fc377d6a36a6c624090`
on the shared Docker `linux/arm64` daemon.

Evidence:

- Retained JSON:
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-b0ca6076-2553.json`
- Evidence JSON SHA-256:
  `a76e0ede931de00369367dbc40fb57cae0a8aa063bce69ff5e1b7d6b6eed0907`
- Runner: `t0395-b0ca6076-2714-24388`
- Docker Server: `29.5.3`
- Manager image:
  `sha256:c2c2b3a391bfe5521d8070eef29e6023620226c8a00a7236dbaadd2c7f147ec3`
- Frontend quality image:
  `sha256:b50026a33dc58da54aeeeb018845edd8fbe10ff0121f2d94d2c6d82b920d35cd`
- PostgreSQL image:
  `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`
- Frontend source fingerprint:
  `7022f9cf35ae4a53cf8eb46387103ac2519f803f939ff297a8ae1df6459cb52a`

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
