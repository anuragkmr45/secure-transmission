---
title: Current live Keycloak BFF session custody
status: current-source evidence
source_sha: 2276752c647ef8e5b50c767316129a607a22af11
scope: Live OIDC, server-side token custody, secure browser session cookie, and Manager mTLS
---

# Current live Keycloak BFF session custody

## Result

`make live-oidc-smoke` passed run `b0008-live-oidc-2276752c-78389` against
Keycloak `26.7.0`. The confidential authorization-code/PKCE flow, discovery
and JWKS, authentication assurance, refresh rotation, same-identity action
step-up, logout/revocation, CA-validated Manager mTLS, encrypted PostgreSQL
session custody, and least-privilege Manager relation boundary all passed.

The browser emitted zero bearer request headers and had zero localStorage or
sessionStorage entries. Its only authenticated state was the
`__Host-hexdns_session` cookie with `HttpOnly`, `Secure`, `SameSite=Strict`,
and an observed maximum age of 121 seconds.

## Evidence

Evidence:

- `hexdns-console/server/bff-session.mjs:912-964` stores the OIDC token set
  in the server-side session and returns a cookie-only browser response.
- `hexdns-console/server/bff-session.mjs:1696-1703` emits the bounded
  `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, `Max-Age` cookie.
- `hexdns-console/server/bff-session.mjs:1438-1447` adds the Manager bearer
  only on the server-side upstream transport.
- `hexdns-console/src/lib/api/client.ts:116-140` uses same-origin cookie
  credentials and removes browser-supplied authorization headers.
- `scripts/dev/live-oidc-smoke.sh` — live setup and QA passed confidential
  PKCE, provider assurance, refresh/revocation, action step-up, Manager
  mTLS, encrypted PostgreSQL custody, and browser exposure checks.
- Retained JSON:
  `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-2276752c-78389.json`
  with SHA-256
  `88c50e1d9f5dfddcd62de86016b13855e842fb67e97b0404e6ddb599cd012fa9`.

## Scope limits

This is same-daemon ARM64 fixture evidence. It does not prove production
Keycloak high availability, external MFA ceremony, multi-replica session
failover, client-secret/certificate issuance or CA rollover, trusted-time
operations, independent UAT, clean-target `HDNS-T0398`, release, or GA.
