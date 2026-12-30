---
title: Current-source frontend quality aggregate after cold-route timeout correction
status: current-source evidence
source_sha: 797569dc819e516eecf8f5f060ee23bcb29d6792
scope: HexDNS browser BFF/session boundary and Dockerized frontend quality
---

# Current-source frontend quality aggregate after cold-route timeout correction

## Result

The committed-source Docker-first frontend aggregate passed after bounding the
cold route-bundle contract test. The browser/API boundary remains bearer-free:
API mode uses the opaque BFF session cookie and keeps OAuth tokens server-side.

## Evidence

Evidence:

- `hexdns-console/e2e/specs/mutation-api-contract.spec.ts` — the guarded
  topology/DNSSEC/secure-DNS route contract now has an explicit 120-second
  test budget for the first ARM64 Vite transform; its page-health assertions
  remain bounded and fail closed.
- `hexdns-console/src/lib/api/client.ts:116-148` — caller-supplied browser
  `Authorization` headers are removed before same-origin credentialed BFF
  requests.
- `hexdns-console/server/bff-session.mjs:57-75,1696-1708` — hardened
  `__Host-hexdns_session` cookie and server-side access/refresh/ID-token
  custody.
- `.hexdns-airgap-work/frontend-quality-evidence/t0395-797569dc-22192.json`
  — retained machine-readable result; SHA-256
  `070c268387860e52005063fe9fd41c5dab74e96aefc5e74443ba47f3b8c9ed60`.

## Verification

- `make frontend-quality-image && make frontend-quality-all`: PASS.
- Fresh PostgreSQL BFF custody: `16/16`.
- BFF/OIDC/TLS tests: `108/108`.
- Browser/API/mock contracts: `144/144`, zero skipped, flaky, or unexpected.
- Client and SSR builds, artifact/browser-secret scans, and source stability:
  PASS.
- Lint: 196 files, zero errors, 16 warnings.
- Exact cleanup: zero project containers, networks, volumes, or runner
  containers; transient run root removed.
- Platform: `linux/arm64`; Manager, PostgreSQL, Bun, Playwright, and quality
  image identities are retained in the JSON evidence.

## Limitations

This is same-daemon ARM64 evidence. It does not prove clean-target
qualification `HDNS-T0398`, independent egress-denial attestation, independent
QA/UAT, production IdP/MFA ceremony, multi-replica/failover acceptance, or
production certificate issuance/renewal/revocation.
