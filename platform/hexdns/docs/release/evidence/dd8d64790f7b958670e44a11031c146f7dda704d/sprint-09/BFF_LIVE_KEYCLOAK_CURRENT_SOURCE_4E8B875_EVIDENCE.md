---
title: Current live Keycloak BFF evidence at 4e8b875
status: evidence
scope: Live Keycloak authorization, server-side token custody, BFF-to-Manager mTLS, browser cookie isolation, and exact cleanup
owner_role: Security Engineer
last_reviewed_sha: 4e8b875c5c6696cc16d37f76bcee4a2983b5ddcf
last_reviewed_date: 2026-07-20
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_LIVE_KEYCLOAK_CURRENT_SOURCE_1A80517_EVIDENCE.md
related_requirements: GA-IDENTITY-001;GA-IDENTITY-002;NFR-SEC-001
related_adrs: ADR-0029
---

# Live Keycloak BFF boundary

Evidence:

- Branch: `codex/hexdns-v1-architecture-maturity`.
- Source commit: `4e8b875c5c6696cc16d37f76bcee4a2983b5ddcf`.
- `make live-oidc-smoke` passed as run `b0008-live-oidc-4e8b875c-16486`.
- Retained runtime evidence is
  `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-4e8b875c-16486.json`
  with SHA-256
  `8235e22e9d4c4ed44be0cebc17fd4ca83ddd7230cd406816fac965094ab919a9`.
- Keycloak `26.7.0` ran as a confidential client with authorization-code flow,
  PKCE S256, discovery/JWKS validation, authentication-assurance enforcement,
  refresh rotation, same-identity step-up, logout cleanup, and retained-refresh
  rejection.
- The Manager authorization path used CA-validated mTLS and required a client
  certificate. PostgreSQL reported encrypted session custody, one encrypted
  session row before logout, zero rows afterward, and denial of direct Manager
  relation access for the BFF runtime role.
- Browser isolation counters were zero bearer request headers, zero
  `localStorage` token entries, and zero `sessionStorage` token entries. The
  browser cookie was `__Host-hexdns_session` with `HttpOnly=true`,
  `Secure=true`, `SameSite=Strict`, and a maximum observed age of 121 seconds.
- The stale privileged mutation was denied before forwarding, the deliberate
  same-identity retry succeeded, the replacement refresh token was accepted,
  and the retained refresh token was rejected. Exact cleanup passed.

Interpretation:

- The requested architecture is implemented and exercised in the bounded live
  fixture: Keycloak access/refresh tokens remain in the BFF/server session;
  the browser holds only the short-lived secure session cookie.
- This is isolated same-daemon ARM64 fixture evidence. It does not prove an
  accepted production IdP/MFA ceremony, multi-replica identity continuity,
  provider outage or signing-key rotation, complete production certificate
  lifecycle/CA rollover, independent broad UAT, clean-target `HDNS-T0398`, or
  GA readiness.

