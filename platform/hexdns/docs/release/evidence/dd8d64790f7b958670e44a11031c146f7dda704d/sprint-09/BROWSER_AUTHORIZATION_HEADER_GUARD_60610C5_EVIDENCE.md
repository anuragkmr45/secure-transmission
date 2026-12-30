---
title: Browser authorization-header guard evidence
status: evidence
scope: HexDNS console BFF browser-token custody
source_sha: 60610c5a17fab9086f5afbf3c3a2d809a199e901
---

# Browser authorization-header guard

## Result

Commit `60610c5` adds a defense-in-depth boundary to the console API client:
`apiRequest()` removes any caller-supplied `Authorization` header before the
browser request is sent. The browser therefore cannot reintroduce bearer-token
forwarding through this shared client. Requests continue to use
`credentials: "same-origin"`, so API mode authenticates with the BFF session
cookie.

This change does not move tokens by itself; the server-side BFF session design
already keeps Manager/Keycloak tokens in the BFF session store and exposes only
the opaque browser cookie.

## Evidence

Evidence:

- `hexdns-console/src/lib/api/client.ts:116-148` — constructs request headers,
  deletes `authorization` case-insensitively, and sends same-origin credentials.
- `hexdns-console/src/lib/api/client.test.ts:13-31` — verifies a browser
  `Bearer` header is absent from the captured fetch request.
- `hexdns-console/server/bff-session.mjs:57-75,1696-1708` — defines the
  `__Host-hexdns_session` production cookie and its HttpOnly, Secure,
  SameSite=Strict, bounded Max-Age attributes; OIDC transaction state uses a
  separate short-lived HttpOnly cookie.

## Verification

- Focused `bun test src/lib/api/client.test.ts`: 17 passed, 0 failed.
- Committed-source `make frontend-quality-image && make frontend-quality-all`:
  retained run `t0395-60610c5-42188`, source SHA `60610c5`, source fingerprint
  `3f2e32814ca98505cc67fb79bb1860ab152fb0b8a92a862d47061189685123a3`.
- PostgreSQL BFF custody: 16/16 passed.
- BFF/OIDC/TLS tests: 108/108 passed.
- Browser/API/mock contracts: 144/144 passed with zero skipped, flaky, or
  unexpected tests.
- Client and SSR builds, artifact/secret scans, and lint passed; lint covered
  196 files with 0 errors and 16 warnings.
- Docker evidence JSON:
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-60610c5-42188.json`
  (SHA-256 `067c079624f0f4d0f212730fade3ae071af4e0a1168c584d97f3357277285619`).
  The run reported source stability and exact zero-resource cleanup.

## Boundary and limitations

This is same-daemon Docker evidence on `linux/arm64`; it is not independent
UAT, production IdP/MFA acceptance, multi-replica failover proof, or clean-target
ARM64 qualification (`HDNS-T0398`). Workload/application certificate issuance
and rotation remain the responsibility of SecureCommKit/HexShield or the
approved site PKI; this console change does not alter certificate ownership.

