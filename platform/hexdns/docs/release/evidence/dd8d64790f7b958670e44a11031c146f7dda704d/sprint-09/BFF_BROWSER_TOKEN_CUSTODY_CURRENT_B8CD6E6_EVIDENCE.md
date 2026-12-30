# BFF browser-token custody audit at `b8cd6e6`

Date: 2026-07-20  
Reviewed source: `b8cd6e6b356872ab208d9b47778d1a0b5d0603ab`  
Production-source comparison: no changes under `hexdns-console/` or
`services/manager-api/` after the live OIDC source `4e8b875c5c6696cc16d37f76bcee4a2983b5ddcf`.

## Result

The requested BFF boundary is implemented for the current API/OIDC path:

- the browser receives an opaque session cookie, not a Keycloak or Manager
  bearer token;
- access, refresh, and ID tokens remain in the server-side BFF session;
- browser API calls use same-origin credentials and strip a caller-supplied
  `Authorization` header;
- production cookies are `HttpOnly`, `Secure`, `SameSite=Strict`, path `/`,
  and bounded by the session absolute/idle lifetime;
- legacy first-party bearer keys are removed on API-mode startup/login/logout;
- `hexdns.demoRole` is the only remaining browser-storage role key and is
  explicitly mock-only, never an API credential.

This audit does not claim production identity-provider, certificate, CA
rollover, reverse-proxy, multi-replica, or clean-target qualification.

## Evidence

### Verified from frontend source

- `hexdns-console/src/lib/api/client.ts:51-78` names and removes only the
  legacy first-party bearer keys from both `localStorage` and `sessionStorage`.
  The cleanup is defensive upgrade hygiene; it is not token storage.
- `hexdns-console/src/lib/api/client.ts:116-140` builds browser requests with
  `credentials: "same-origin"` and deletes `authorization` before dispatch.
  Mutations receive the BFF CSRF header when available.
- `hexdns-console/src/lib/api/auth.tsx:131-171` clears legacy keys during
  startup, login, and logout, and obtains the actor through `/api/v1/auth/me`.
  No browser token is read or returned by the auth context.
- `hexdns-console/src/lib/role.tsx:180-225` persists only
  `hexdns.demoRole`; `readStoredRole` and `setRole` are guarded by
  `isMockMode()`. API mode derives the role from the Manager actor contract.

### Verified from BFF source

- `hexdns-console/server/bff-session.mjs:57-87` defaults to secure cookies,
  names the production cookie `__Host-hexdns_session`, and bounds the absolute
  and idle session lifetimes.
- `hexdns-console/server/bff-session.mjs:1696-1703` emits `HttpOnly`,
  `Secure` (when secure mode is enabled), `SameSite=Strict`, `Path=/`, and a
  calculated `Max-Age` for the session cookie.
- `hexdns-console/server/bff-session.mjs:1438-1447` is the server-only Manager
  transport boundary; it adds the upstream bearer from the server session and
  never receives it from browser storage.
- `hexdns-console/server/bff-session.mjs:912-964` stores the OIDC token set in
  the BFF session after authorization-code exchange. The callback response
  exposes the session cookie, not token fields.

### Verified from tests and runtime evidence

- `hexdns-console/server/bff-session.test.mjs:69-105` asserts secure opaque
  cookie attributes and that access/refresh tokens are absent from the login
  response.
- `hexdns-console/src/lib/api/client.test.ts:14-31,256-313` asserts browser
  `Authorization` stripping and legacy-storage cleanup.
- `hexdns-console/e2e/specs/bff-browser-session-contract.spec.ts:1-149`
  asserts no browser bearer storage/headers across API calls.
- `hexdns-console/e2e/specs/bff-keycloak-session-security.spec.ts:1-33`
  asserts OIDC login remains bearer-free in browser requests.
- Live evidence
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_LIVE_KEYCLOAK_CURRENT_SOURCE_4E8B875_EVIDENCE.md`
  records run `b0008-live-oidc-4e8b875c-16486`: zero browser bearer headers,
  zero local/session storage token entries, and a secure `__Host-` cookie.
- The authorized frontend quality evidence
  `FRONTEND_QUALITY_CURRENT_791A209_EVIDENCE.md` records BFF custody `16/16`,
  BFF/OIDC/TLS `108/108`, and browser/API/mock `144/144`, with zero skipped,
  flaky, or unexpected tests.

## Boundary classifications

| Mechanism | Classification | Reason |
| --- | --- | --- |
| Production opaque cookie | Implemented and used | BFF cookie construction and live OIDC evidence pass. |
| Server-side Keycloak access/refresh/ID custody | Implemented and used | OIDC callback/session code and encrypted-session evidence pass. |
| Browser bearer removal | Implemented and used | Client guard, unit tests, browser contracts, and live smoke pass. |
| Mock role persistence | Implemented but optional | `hexdns.demoRole` is deliberately limited to mock mode. |
| Development insecure cookie | Implemented but optional | `secureCookies=false` is accepted only with an `http://` development origin; production must leave it enabled. |
| Production IdP/MFA and certificate lifecycle | Not yet qualified | The repository records fixture/live-lab proof, not production provisioning, rotation, revocation, CA rollover, or independent acceptance. |

## Remaining action

No production code change is justified by this audit. The next evidence must
come from an accepted production-like IdP/reverse-proxy/multi-replica run and
the separate transport/application certificate lifecycle owner. The ARM64
clean-target requirement remains `HDNS-T0398`; shared-daemon ARM64 evidence is
not a substitute.
