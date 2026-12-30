---
title: Current-source frontend quality aggregate at 462f86d
status: current-source evidence
source_sha: 462f86d706ef4c34342a971c0432ba3b8c45df80
scope: BFF/session custody, frontend builds, browser/API/mock contracts, and artifact hygiene
---

# Current-source frontend quality aggregate

## Result

The approved `make frontend-quality-all` aggregate passed at source
`462f86d706ef4c34342a971c0432ba3b8c45df80` as run
`t0395-462f86d7-86709`.

## Evidence

Evidence:

- `.hexdns-airgap-work/frontend-quality-evidence/t0395-462f86d7-86709.json`
  — retained evidence; SHA-256
  `819485c73267b0a5820f3aea7911d6ba716d44977e237e93e8d2db4c658e9b34`.
- `hexdns-console/src/lib/api/client.ts` — browser authorization stripping,
  same-origin credentials, and legacy bearer-key cleanup.
- `hexdns-console/server/bff-session.mjs` — bounded encrypted server-side
  session/token custody and cookie policy.

## Verification

- Fresh PostgreSQL BFF custody: `16/16`.
- BFF/OIDC/TLS server tests: `108/108`.
- Browser/API/mock contracts: `144/144`, with zero skipped, flaky, or
  unexpected tests. The BFF browser cases explicitly verified an opaque
  session and no browser bearer.
- Client and SSR builds: PASS.
- Artifact and browser-secret scans: PASS.
- Lint: 196 files, zero errors, 16 warnings.
- Platform: Linux ARM64; Docker server `29.5.3`.
- Exact cleanup: zero project containers, networks, volumes, and runner
  containers; source remained unchanged and the transient run root was
  removed.

## Limitations

This is same-daemon ARM64 evidence. It does not close clean-target
`HDNS-T0398`, independent egress attestation, broad role UAT, production PKI
issuance/revocation/CA rollover, multi-replica failover, release, or GA
acceptance. The broad `make test-uat` gate remains explicitly blocked.
