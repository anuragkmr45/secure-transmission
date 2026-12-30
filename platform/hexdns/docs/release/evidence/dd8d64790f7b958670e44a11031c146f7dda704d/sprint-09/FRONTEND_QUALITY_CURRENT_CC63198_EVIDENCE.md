---
title: Current-source frontend quality aggregate
status: evidence
scope: HexDNS browser BFF/session boundary and frontend contract quality
source_sha: cc63198fc7b238d2a05e472d9d07bdaccf9339d1
---

# Current-source frontend quality aggregate

## Result

The Docker-first frontend aggregate passed at the current committed source.
The API-mode browser contract continues to use the opaque BFF session cookie;
the browser does not retain or forward a bearer token.

## Evidence

Evidence:

- `hexdns-console/src/lib/api/client.ts:116-148` — caller-supplied browser
  `Authorization` headers are removed before the same-origin BFF request.
- `.hexdns-airgap-work/frontend-quality-evidence/t0395-cc63198f-66289.json`
  — retained machine-readable result; SHA-256
  `eaf0e18e5c492ac465276271223ea63fcf759168a81aae979b3217e9149f67cc`.
- `hexdns-console/server/bff-session.mjs:57-75,1696-1708` — hardened
  `__Host-hexdns_session` cookie and server-side token custody.

## Verification

- `make frontend-quality-image && make frontend-quality-all`: PASS.
- PostgreSQL BFF custody: `16/16`.
- BFF/OIDC/TLS tests: `108/108`.
- Browser/API/mock contracts: `144/144`, zero skipped, flaky, or unexpected.
- Client and SSR builds, artifact/browser-secret scans, and source stability:
  PASS.
- Lint: 196 files, zero errors, 16 warnings.
- Exact cleanup: zero project containers, networks, and volumes; transient run
  root removed.
- Platform: `linux/arm64`; Manager, PostgreSQL, quality, Bun, and Playwright
  image identities are retained in the JSON evidence.

## Limitations

This is same-daemon ARM64 evidence. It does not prove clean-target
qualification `HDNS-T0398`, independent egress attestation, production IdP/MFA
ceremony, multi-replica/failover acceptance, or production certificate
issuance/renewal/revocation.
