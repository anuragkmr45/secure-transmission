---
title: BFF Login and Authenticated API Rate-Limit Evidence
status: in-progress-candidate
scope: HexDNS Version 1 process-local console BFF abuse controls
owner_role: Security Engineer
last_reviewed_sha: 930be0df6bc0d89ff63a9c1d65fb044cb4e36cf6
last_reviewed_date: 2026-07-17
supersedes: []
related_requirements: [PRD-FUNC-001, PRD-MAT-010, FRD-MAT-010, NFR-MAT-010, TRD-MAT-010, GA-MAT-010]
related_adrs: [ADR-0029]
---

# BFF Login and Authenticated API Rate-Limit Evidence

## Outcome

Commits `399c511` and `70d8fa2` add bounded process-local abuse controls to the existing browser-bearer-free BFF boundary:

- local login, OIDC login initiation, and bootstrap share one fixed-window budget keyed by a salted hash of the direct socket peer;
- authenticated API requests use a separate fixed-window budget keyed by the already-hashed opaque session identifier;
- logout remains available after the authenticated API budget is exhausted;
- denial is a no-store `429 BFF_RATE_LIMITED` response with an integer `Retry-After` header;
- forwarded identity headers are not trusted, preventing an Internet client from choosing a new limiter key through `X-Forwarded-For`;
- both limiter maps have a hard key bound and fail closed at capacity until an expired window can be reclaimed;
- production uses a monotonic clock, while deterministic unit tests inject their clock;
- production and development configuration reject zero, negative, fractional, nonnumeric, and unsafe integer values before serving.

This closes only the bounded single-process rate-limit sub-gap. It is not distributed rate limiting, account lockout, bot detection, a trusted-proxy design, live Keycloak qualification, independent QA/UAT, or production acceptance. `HDNS-B0008` remains In Progress.

## Implemented boundary

| Boundary | Default | Key | Covered requests |
|---|---:|---|---|
| Pre-session authentication | 10 requests per 60 seconds | Salted SHA-256 of `request.socket.remoteAddress` | Local login, OIDC authorization initiation, bootstrap |
| Authenticated API | 600 requests per 60 seconds | Existing opaque-session hash | All authenticated BFF API requests except logout |
| Per-limiter key capacity | 20,000 live keys | N/A | Each limiter fails closed when full and reclaims expired windows |

The direct socket peer is the only trusted pre-session network identity. In a reverse-proxy deployment this means all clients behind that peer share its login budget unless a separately designed and verified trusted-proxy boundary is introduced. The current code intentionally does not trust `Forwarded`, `X-Forwarded-For`, or similar browser-controlled headers.

Configuration is explicit in the production image, on-prem Compose profile, development example, and Vite BFF:

- `HEXDNS_BFF_LOGIN_RATE_LIMIT_WINDOW_MS=60000`
- `HEXDNS_BFF_LOGIN_RATE_LIMIT_MAX_ATTEMPTS=10`
- `HEXDNS_BFF_API_RATE_LIMIT_WINDOW_MS=60000`
- `HEXDNS_BFF_API_RATE_LIMIT_MAX_REQUESTS=600`
- `HEXDNS_BFF_RATE_LIMIT_MAX_KEYS_PER_LIMITER=20000`

The full Playwright contract intentionally creates many isolated sessions from one loopback peer. Its web server sets the explicit bounded test-only login budget to 1,000; production defaults are unchanged and rate limiting is not disabled.

## Code evidence

- `hexdns-console/server/bff-session.mjs`: limiter construction, request placement, monotonic clock, hashed keys, capacity handling, `429` response, and direct socket-peer middleware context
- `hexdns-console/server/bff-session.d.mts`: typed limiter options
- `deploy/onprem/images/console-server.mjs`: strict production environment parsing and handler wiring
- `deploy/onprem/images/console.Dockerfile`: production defaults
- `deploy/onprem/docker-compose.vm1-management.yml`: on-prem defaults
- `hexdns-console/vite.config.ts`: strict development/test environment parsing and handler wiring
- `hexdns-console/.env.example`: documented operator settings
- `hexdns-console/playwright.config.ts`: bounded test-only loopback budget

## Test and gate evidence

Focused exact-source checks:

- BFF/OIDC Node tests: 25/25 pass, including local/OIDC/bootstrap shared budgeting, per-session API budgeting, available logout, reset, client separation, bounded-map fail-closed/reclamation, malformed settings, and a real loopback middleware case proving spoofed `X-Forwarded-For` cannot bypass the limit;
- TypeScript `--noEmit`: pass;
- client and SSR production build: pass;
- lint: zero errors and 16 warning-class findings;
- strict route/version/Compose contract: 190/190 routes, 13/13 version projections, and 11/11 Compose renders;
- repository secret scan: pass;
- validator self-tests: 122/122 pass;
- invalid `HEXDNS_BFF_RATE_LIMIT_MAX_KEYS_PER_LIMITER=0` production-style Vite configuration: rejected before build as expected.

Exact Docker aggregate for committed source `70d8fa2dab3f3e5c2e2ef376eefc833b142d3984`:

- run/project: `t0395-70d8fa2d-8743` / `hexdns_frontend_70d8fa2d_t0395-70d8fa2d-8743`;
- retained JSON: `.hexdns-airgap-work/frontend-quality-evidence/t0395-70d8fa2d-8743.json`;
- retained JSON SHA-256: `0e7a276e79dfd404083954d7c0be265937534069960f64daf220dc19336325ee`;
- source fingerprint: `dbd923af07dfb0564791081fec35992cbf5d291c9e0bfe9c8a33cd1567f89266`;
- frontend context SHA-256: `c3a6e00e02803fa266145ea14d9c20a781a9c82a7ba390c07be2b080ee3a6962`;
- quality image: `sha256:68d0c2d4b391d0a9dfaf76b551a3401c372fd5a678a32b48afd4a0ce5c217af1`;
- Manager image: `sha256:816a56246491d25df3a985509d76e015d87c6bf14bc1a9afbae838fadf2f29fa`;
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`;
- build, zero-error lint, browser preparation, artifact/secret scans, source-stability check, and version parity: pass;
- browser/API/mock contract: 142 discovered, expected, and executed; 142 passed; zero skipped, flaky, or unexpected;
- cleanup: zero project containers, networks, volumes, or runner containers; transient run root removed.

Final canonical synchronization also passed 38 documents and 12 ADRs with zero warnings/errors, the 526-row tracker with 88 Done and zero Ready, 386/386 traceability, 122/122 validator self-tests, 190/190 OpenAPI routes, 13/13 version projections, 11/11 Compose renders, 18/18 API fixtures, Dockerized formatting, secret scanning, and diff hygiene. The complete security target passed log redaction, password/session/token hardening, break-glass default, audit integrity, compliance, identity, and secret scanning. Scoped lab teardown left zero `lab` containers or networks; only the two documented persistent database volumes remain.

The preceding aggregate at `399c511` is rejected evidence. It reached browser execution but the production-default login budget was exhausted by the full suite's intentionally repeated isolated logins. The scanner then refused to retain secret-bearing error contexts, and exact cleanup removed the run. Commit `70d8fa2` supplies only the explicit bounded Playwright budget described above; it does not weaken production defaults.

## Security disposition

Implemented and used at bounded scope:

- no browser bearer/token custody and no change to authoritative Manager RBAC;
- login/OIDC-initiation/bootstrap budgeting before expensive authentication work;
- per-opaque-session API budgeting;
- logout availability after API exhaustion;
- no-store generic denial body and bounded `Retry-After`;
- salted/hashed pre-session identity with no raw peer retained in limiter state;
- direct socket-peer trust only; forwarded identity spoofing does not bypass the limit;
- bounded key cardinality, expiry reclamation, and fail-closed capacity behavior;
- strict positive-integer configuration and safe production defaults.

## Open before acceptance

- Limiter state remains process-local and restart-losing, so replicas do not share budgets. Subsequent commit `1fabb2d` adds shared session and revocation state but does not distribute the rate limiter; see `BFF_SHARED_SESSION_CUSTODY_IMPLEMENTATION.md`.
- Reverse-proxy deployments aggregate all clients at the proxy peer. A trusted-proxy allowlist and normalized client-address contract are not implemented.
- Fixed windows allow a boundary burst and do not provide adaptive throttling, progressive delay, account lockout, or distributed abuse correlation.
- The public configuration endpoint and OIDC callback do not consume these budgets. The callback remains bound by one-time state, nonce, PKCE, transaction expiry, exact origin, and bounded transport.
- Commit `930be0d` subsequently adds the bounded per-response executable CSP nonce recorded in `BFF_CSP_NONCE_IMPLEMENTATION.md`; removal of its isolated dynamic-style exception remains open. Commit `1fabb2d` subsequently adds encrypted shared session/token custody recorded in `BFF_SHARED_SESSION_CUSTODY_IMPLEMENTATION.md`. Live Keycloak lifecycle, distributed limiting, refresh-token reuse detection, MFA/step-up, independent security testing, real-role UAT, and production monitoring remain open.
- T0398 clean-target offline qualification remains Blocked pending the required initially empty ARM64 daemon/VM and independently hashed public-egress-denial evidence.

Product, release, independent QA/UAT, and GA remain **NO-GO / UNVERIFIED**.

## Recovery

The change mutates no Manager database, DNS provider, Agent desired state, certificate, or serving generation. A rejected rollout may restore the prior BFF executable/configuration and restart the console, which invalidates process-local sessions and requires login again. Never recover by restoring browser `localStorage` bearer storage. If a configured budget causes operator lockout, restore a reviewed positive configuration value and restart the BFF; do not disable CSRF, cookie protection, token custody, or Manager RBAC.
