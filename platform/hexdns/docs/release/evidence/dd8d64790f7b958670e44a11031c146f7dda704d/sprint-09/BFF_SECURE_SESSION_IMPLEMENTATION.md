---
title: BFF Secure Session, Keycloak, and Durable Subject Binding Evidence
status: in-progress-candidate
scope: HexDNS Version 1 local Manager and opt-in Keycloak/OIDC browser session boundary
owner_role: Security Engineer
last_reviewed_sha: dca320c
last_reviewed_date: 2026-07-18
supersedes: []
related_requirements: [PRD-FUNC-001, PRD-FUNC-025, PRD-MAT-010, FRD-MAT-010, NFR-MAT-010, TRD-MAT-010, GA-MAT-010]
related_adrs: [ADR-0029]
---

# BFF Secure Session, Keycloak, and Durable Subject Binding Evidence

## Outcome

Commits `653d53d` and `a35377d` implement the bounded management authentication path requested for HexDNS:

- the browser stores only an opaque secure session cookie and never receives a Manager, Keycloak access, refresh or ID token;
- the BFF stores local Manager or Keycloak credentials in process memory and constructs the upstream Manager `Authorization` header;
- opt-in OIDC uses authorization code with PKCE S256, state, nonce, exact issuer/endpoints/redirect and RS256 ID-token verification;
- the Manager independently validates RS256 access tokens and resolves only an explicit active `(issuer, subject)` binding to an existing active HexDNS user while database RBAC remains authoritative;
- migration 023 persists immutable subject bindings with unique issuer/subject and issuer/user constraints, `ON DELETE RESTRICT`, audited creation and audited revocation;
- access-token refresh and replacement refresh-token custody occur only on the BFF, and refresh failure fails closed;
- local authentication remains the default and all on-prem OIDC settings remain disabled/empty unless explicitly configured.

This is code and deterministic test evidence, not live Keycloak, independent QA, UAT, production or GA evidence.

## Implemented boundary

- `hexdns-console/server/bff-session.mjs`: 256-bit opaque session/CSRF/transaction values; SHA-256-keyed bounded maps; local and OIDC token custody; login rotation; refresh serialization; logout/upstream-401/refresh-failure revocation; idle/absolute expiry; exact-origin/`Sec-Fetch-Site`/CSRF mutation checks; browser-authorization stripping; body bounds and allowlisted browser responses.
- `hexdns-console/server/oidc-client.mjs`: bounded discovery/JWKS/token transport, same-origin provider endpoint policy, HTTPS by default, PKCE exchange, refresh-token rotation support, RS256 ID-token verification, state/nonce inputs and server-side provider logout.
- `hexdns-console/src/lib/api/client.ts` and `auth.tsx`: same-origin credentials, module-memory CSRF value, `/auth/me` discovery and no browser bearer or `localStorage` session field.
- `deploy/onprem/images/console-server.mjs`: TLS-required production BFF, exact callback URI, provider CA support and mandatory production client-secret file.
- `services/manager-api/internal/identity/oidc.go`: bounded RS256 JWT/JWKS validation for issuer, subject, audience, authorized party and expiry/not-before/issued-at.
- `services/manager-api/internal/api/server.go` and `identity_audit.go`: subject-bound authentication plus `security:read` list and `security:write` create/revoke operations; the configured issuer is server-selected.
- `services/manager-api/internal/store/oidc_binding_postgres.go`, `oidc_binding_seed.go` and migration `023_oidc_identity_bindings.sql`: durable/fixture lookup, permanent uniqueness, row-serialized revocation and transaction-bound audit.
- `services/manager-api/internal/api/oidc_binding_api_test.go`: pre-binding denial, wrong-username-claim isolation, RBAC, strict/bounded inputs, duplicate defense, token non-disclosure and revocation tests.
- `services/manager-api/internal/config/config.go` and `deploy/onprem/docker-compose.vm1-management.yml`: fail-closed configuration and disabled defaults.

The production session cookie is `__Host-hexdns_session; Path=/; HttpOnly; Secure; SameSite=Strict`, with no `Domain`, a default 15-minute absolute lifetime and a 5-minute server-side idle lifetime. The five-minute one-time `__Host-hexdns_oidc` transaction cookie is HttpOnly/Secure/SameSite=Lax so a top-level provider callback can return while the main session stays Strict.

The current BFF also rejects `secureCookies=false` whenever the configured public origin is HTTPS. The explicit insecure cookie mode is therefore limited to an HTTP development origin; an HTTPS production wiring mistake fails at handler construction instead of issuing a non-Secure session cookie. Focused coverage adds this negative case while retaining the existing HTTP development middleware tests.

## Test and gate evidence

The final source and exact aggregate passed:

- focused Node BFF/OIDC tests: 18/18;
- complete Manager Go test suite: pass across all packages;
- Manager/OpenAPI strict route parity: 182/182;
- focused Keycloak browser token-isolation contract: pass;
- `make frontend-quality-image`: pass;
- `make frontend-quality-all`: client/SSR production build, lint, preparation, artifact/secret scans, unchanged-source verification and cleanup pass;
- Playwright exact API/mock aggregate: 137/137 with zero skipped, flaky or unexpected results;
- repository secret scan: pass;
- Compose render: 11/11, with 362 pre-existing strict hardening warnings and zero render errors.

Exact retained aggregate identity:

- implementation commits: `653d53d`, `a35377d`
- run/project ID: `t0395-a35377da-34321`
- evidence: `.hexdns-airgap-work/frontend-quality-evidence/t0395-a35377da-34321.json`
- evidence SHA-256: `3239f99d135ef18310b3e6f52496c0cf7627e8009fc210f463eff1768243836e`
- source fingerprint: `d9a4db8f4d155e40256cb797216bb7fca8538927e4329af7bd992b93a0ddcba8`
- quality image: `sha256:93d8163fc66e8743e28a7ecbe1f68b0db87785f17e3ee8473ff09cc8c9b36986`
- Manager fixture image: `sha256:28227e08c0aa0e584c37d660b07bdf41642c133082cc858d0a8cd955c0d17267`
- PostgreSQL fixture image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`

## Current source refresh — 2026-07-18

Commit `dca320c2` adds a construction-time guard that rejects
`secureCookies=false` whenever the configured public origin is HTTPS. Explicit
HTTP development mode remains supported; a production-origin downgrade now
fails closed before a non-Secure session cookie can be issued. Host focused
BFF/session coverage passed 65/65, including the negative HTTPS-origin case.

The Docker-first exact aggregate `t0395-dca320c2-30164` passed PostgreSQL BFF
custody 16/16, BFF/OIDC 102/102, client/SSR build, CSP/error/SSR checks,
zero-error lint, artifact/browser-secret scans and 144/144 API/mock browser
contracts with zero skipped, flaky or unexpected results. Source-unchanged and
project/runner cleanup checks passed. This is same-daemon `linux/arm64`
evidence; it does not close the clean-target T0398 qualification or live
Keycloak/production acceptance.

Evidence:

- `.hexdns-airgap-work/frontend-quality-evidence/t0395-dca320c2-30164.json`
  (SHA-256 `4ceeb3a697306453fa48da48a6c555762419e7e6ca5371c5ebbf7e4ac68589a2`)
- quality image `sha256:cf2c847e4d8bc10aa211691bb06517d68a3393132824d6845cab87d21d845886`
- source fingerprint `bf9cc4519304381806648aab41d221e4a92d914492add0f98c6e08d2f05245e0`

The earlier mock-isolation assertion was corrected to permit only the legitimate bearer-free BFF discovery GETs `/api/v1/auth/me` and `/api/v1/auth/config`; it still rejects Manager credentials and all other cross-mode traffic. The Keycloak browser specification is included in the exact Playwright project, producing 137 rather than the preceding 136 cases.

## Security disposition

Implemented and exercised at bounded scope:

- no script-readable Manager or OAuth bearer and no browser-generated `Authorization` header;
- secure, HttpOnly, SameSite and short-lived cookie attributes;
- authorization-code/PKCE/state/nonce transaction binding;
- exact issuer, redirect, provider-origin, audience, authorized-party and JWT-time validation;
- server-side access/refresh/ID-token custody and access-token refresh;
- session fixation resistance, logout, expiry and refresh/upstream-failure revocation;
- CSRF plus exact-origin denial before upstream mutation;
- bounded token/response/request/session inputs and TLS/CA enforcement;
- explicit issuer/subject binding, server-selected issuer, duplicate/reassignment defense, active-user checks, RBAC and transaction-bound binding audit;
- unchanged server-side Manager RBAC authority and disabled defaults.

## Open before acceptance

- A live Keycloak instance was not deployed or exercised. Provider outage, signing-key rotation, clock skew, failover and end-to-end logout are unqualified.
- The durable binding API has no accepted UI or independent subject-verification/account-linking ceremony. Its deterministic API tests use the fixture store; the exact aggregate applies migration 023 to fresh PostgreSQL but does not exercise a live Keycloak-to-PostgreSQL binding lifecycle.
- At this historical checkpoint, sessions and tokens were process-local and restart-losing. Subsequent commit `1fabb2d` adds encrypted shared PostgreSQL custody, cross-replica revocation, one-time transactions and serialized refresh; see `BFF_SHARED_SESSION_CUSTODY_IMPLEMENTATION.md`. Privilege-change notification remains absent.
- At this historical checkpoint, returned refresh-token rotation was honored but reuse detection and comprehensive token revocation were absent. Subsequent commit `bae932a` adds discovered standard access/refresh-token cleanup and local-deletion ordering; refresh-token family/reuse detection remains absent. See `BFF_TOKEN_REVOCATION_IMPLEMENTATION.md`.
- Keycloak group/role mapping, automatic provisioning, MFA/step-up and complete independent XSS/browser-policy acceptance are absent. This checkpoint predated commits `399c511`/`70d8fa2`, which later add bounded process-local BFF login/API limits; `930be0d`, which later adds per-response executable CSP nonces while retaining one isolated dynamic-style exception; and `1fabb2d`, which later adds encrypted shared session/token custody. Distributed limiting and trusted-proxy identity remain open. See `BFF_RATE_LIMITING_IMPLEMENTATION.md`, `BFF_CSP_NONCE_IMPLEMENTATION.md` and `BFF_SHARED_SESSION_CUSTODY_IMPLEMENTATION.md` for the later exact-source evidence.
- Independent QA, real-role UAT, canary/rollback operations, monitoring and production acceptance are absent.
- The clean-target T0398 initially empty ARM64 import/execution gate remains deferred until the required machine/daemon is available; the passing same-daemon aggregate does not close it.

Migration 023 is applied by the fresh-PostgreSQL exact aggregate. It retains revoked bindings permanently, so the public API cannot silently reassign an external subject or the same issuer's second subject to one local user. Incorrect binding repair requires an explicitly reviewed offline procedure; provider-backed lifecycle, restart/failover and independent PostgreSQL CRUD acceptance remain open.

Product, release, UAT and GA remain **NO-GO / UNVERIFIED**.

## Recovery

The change does not mutate DNS provider state, Agent desired state or a serving generation. On a failed deployment, disable OIDC at BFF and Manager, discard process-local sessions/provider grants, restart affected services and use audited local recovery. Revoke an incorrect binding before repair and never restore username matching or `localStorage` bearer sessions. A BFF restart deliberately fails closed and requires users to authenticate again.
