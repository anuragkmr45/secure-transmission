---
title: Current-source live Keycloak BFF custody evidence
status: evidence
scope: HexDNS browser session and OIDC token custody
source_sha: 1a8051770d18f8ab0bc6e188a0c06802872bce43
---

# Live Keycloak BFF custody

## Result

The current committed source passed the live Keycloak/OIDC smoke. The browser
received an opaque `__Host-hexdns_session` cookie only; Keycloak access,
refresh, and ID tokens remained in encrypted server-side session custody.

## Evidence

Evidence:

- `hexdns-console/server/bff-session.mjs:57-75,1696-1708` — production
  cookie naming and HttpOnly/Secure/SameSite/bounded-lifetime attributes.
- `hexdns-console/server/bff-session-store.mjs` — encrypted shared session
  storage and token rotation/revocation paths.
- `scripts/dev/live-oidc-smoke.sh` — pinned Keycloak, Manager mTLS, PostgreSQL
  privilege, browser-storage, refresh, step-up, and cleanup assertions.
- `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-1a805177-48414.json`
  — retained machine-readable result; SHA-256
  `6227d68be2d732b2efc49f0bfb25b2915459fbe7733739efe043d33faf5b5e10`.

## Verification

- `make live-oidc-smoke`: PASS,
  `b0008-live-oidc-1a805177-48414`.
- Keycloak 26.7.0 confidential authorization-code and PKCE-S256 flow passed.
- Signed discovery/JWKS and authentication-assurance enforcement passed.
- Refresh rotation, same-identity action step-up, deliberate retry, logout,
  revocation, and retained-refresh rejection passed.
- Manager authorization used validated mutual TLS; PostgreSQL Manager-relation
  access was denied to the BFF runtime role.
- Browser evidence: bearer request headers `0`, localStorage entries `0`,
  sessionStorage entries `0`; cookie `__Host-hexdns_session` was HttpOnly,
  Secure, SameSite=Strict, with a maximum observed lifetime of 121 seconds.
- Exact cleanup passed.

## Limitations

This is current-source same-daemon ARM64 evidence. It does not prove production
provider MFA ceremony, independent identity UAT, multi-replica/failover or
trusted-time operations, production certificate issuance/renewal/revocation,
or clean-target ARM64 qualification `HDNS-T0398`.

