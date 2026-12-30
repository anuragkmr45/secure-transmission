---
title: BFF Per-Response CSP Nonce Evidence
status: in-progress-candidate
scope: HexDNS Version 1 production console response and SSR script/style-element policy
owner_role: Security Engineer
last_reviewed_sha: 930be0df6bc0d89ff63a9c1d65fb044cb4e36cf6
last_reviewed_date: 2026-07-17
supersedes: []
related_requirements: [PRD-FUNC-001, PRD-MAT-010, FRD-MAT-010, NFR-MAT-010, TRD-MAT-010, GA-MAT-010]
related_adrs: [ADR-0029]
---

# BFF Per-Response CSP Nonce Evidence

## Outcome

Commit `930be0df6bc0d89ff63a9c1d65fb044cb4e36cf6` replaces the production console's executable inline-script allowance with a server-owned nonce boundary:

- the network-facing console creates a fresh 32-byte random Base64 nonce for every response;
- the same validated nonce is placed in the `Content-Security-Policy` header and passed to the trusted SSR context;
- TanStack Start applies the nonce to SSR-generated script and style elements;
- an externally supplied internal-header value is removed and cannot select the trusted nonce;
- malformed nonces fail closed;
- script attributes are denied with `script-src-attr 'none'`, and executable policy contains no `'unsafe-inline'`;
- catastrophic SSR error HTML uses a nonce-bearing style element and contains no inline event handler;
- the network wrapper reapplies its reviewed security headers after SSR and destroys an already-started response on a late server failure rather than attempting an invalid header rewrite.

This is a bounded CSP improvement, not complete BFF or XSS acceptance. Existing React, Radix, Recharts and HexDNS views still require dynamic HTML `style` attributes, so the policy retains exactly one isolated exception: `style-src-attr 'unsafe-inline'`. Subsequent commit `1fabb2d` adds encrypted shared session/token custody and cross-replica revocation, recorded in `BFF_SHARED_SESSION_CUSTODY_IMPLEMENTATION.md`. Distributed rate limits, trusted-proxy identity, live Keycloak, MFA/step-up, independent QA/UAT and production acceptance remain open. `HDNS-B0008` remains In Progress and `HDNS-T0444` remains Backlog on its parent dependency.

## Code evidence

- `hexdns-console/csp-security.server.mjs:5-31`: 256-bit response nonce generation and reviewed CSP directives
- `hexdns-console/csp-nonce.mjs:1-15`: exact nonce shape validation and fail-closed requirement
- `deploy/onprem/images/console-server.mjs:168-238`: per-response ownership, trusted SSR context, header reapplication and headers-sent failure behavior
- `hexdns-console/src/server.ts:28-89`: forged-header removal, trusted context propagation and nonce-aware catastrophic SSR handling
- `hexdns-console/src/router.tsx:7-24`: server-only nonce retrieval and TanStack SSR nonce configuration
- `hexdns-console/src/start.ts:7-20`: nonce-aware request error middleware
- `hexdns-console/src/lib/error-page.ts:3-32`: nonce-bearing catastrophic error style and script-free recovery links
- `deploy/onprem/images/console.Dockerfile`: production image includes the reviewed CSP modules
- `hexdns-console/Dockerfile.quality` and `scripts/quality/frontend-quality-entrypoint.sh`: read-only Docker quality execution of the retained SSR build and security tests

## Expected-red and defect correction

The focused tests first failed against the prior implementation because SSR inline styles had no nonce, the catastrophic error page used an inline `onclick`, and malformed nonces were accepted. Development then exposed and corrected three additional defects before acceptance:

1. a test matcher failed when a valid random Base64 nonce contained `+`;
2. reconstructing a cross-realm development `Request` reused incompatible private state;
3. sharing a server-only module through the client router violated the build import boundary.

Senior review then found that the outer production `catch` could try to set headers after a streamed response had started. The final source checks `headersSent` and destroys that response instead.

## Focused test evidence

- `hexdns-console/src/lib/error-page.test.ts`: 2/2 pass for nonce-bearing, handler-free catastrophic HTML and malformed-nonce rejection;
- `hexdns-console/server/csp-security.test.mjs`: 5/5 pass for random unique nonce shape, strict executable policy, malformed input, trusted SSR propagation/forgery rejection, and production-module wiring;
- focused lint: zero errors; the repository's 16 existing Fast Refresh warning-class findings remain;
- Vite server smoke: `/login` and `/src/router.tsx` both returned HTTP 200 after the isomorphic import-boundary correction.

## Exact committed-source Docker aggregate

`make frontend-quality-all` passed against exact committed source `930be0df6bc0d89ff63a9c1d65fb044cb4e36cf6`:

- run/project: `t0395-930be0df-42393` / `hexdns_frontend_930be0df_t0395-930be0df-42393`;
- retained JSON: `.hexdns-airgap-work/frontend-quality-evidence/t0395-930be0df-42393.json`;
- retained JSON SHA-256: `76559b00cce4bcbde41fae911b1f6aafc9daf8415b57b80245775c952aed1c2b`;
- source fingerprint: `5c69dbb36d92ca03b9e45d9cc9b41717a77706d05b55d18eed30c88fe09112b2`;
- quality image: `sha256:028c4582cd6656a9fc0d031482253ccd6e7357a9c00d59d38f3911858eb8509b`;
- Manager image: `sha256:816a56246491d25df3a985509d76e015d87c6bf14bc1a9afbae838fadf2f29fa`;
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`;
- all 37 migrations, client and SSR production builds, 2/2 error-page and 5/5 CSP tests, lint over 185 files with zero errors and 16 warnings, artifact/browser-secret scans, version parity and source-stability checks: pass;
- browser/API/mock contract: 142 discovered, expected and executed; 142 passed; zero skipped, flaky or unexpected;
- cleanup: zero project containers, networks, volumes or runner containers; source unchanged and transient run root removed;
- duration: 364 seconds.

The aggregate is supporting same-daemon regression evidence. It is not independent QA, broad UAT, clean-target T0398, live Keycloak, production, release or GA evidence.

## Cross-layer and security regression

The complete security gate passed log redaction, password/session/token hardening, break-glass default, audit integrity, compliance, identity and high-confidence secret scanning. A full worktree-bound regression with the final CSP source bytes passed the Manager and Agent suites, 18 API fixtures, PowerDNS/Unbound/dnsdist UDP/TCP/refusal checks, Manager direct provider mutations, governed workflow publication, signed leased Agent delivery, Manager restart/service health, two-site HA and the 61/61 scheduler matrix across all 37 migrations. The retained scheduler record is `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-61454296-1784241444-37251.json`, SHA-256 `c903b49df7152bdfde3fd4a688f7b11600393186708d408799c03ea20cbff0b0`; it reports unchanged worktree fingerprint `c856bad4b7ddfea3512e77c9d17d65325bfb6b5e8f145ec459be4b57a90ffb6c` and zero run-owned resources. Because that record is worktree-bound and its Git head predates the source commit, it is not described as exact committed-source scheduler evidence.

## Production image runtime smoke

The actual `deploy/onprem/images/console.Dockerfile` image was started on loopback HTTP only with the explicit development override `HEXDNS_BFF_ALLOW_INSECURE_HTTP=true`. The container was externally constrained to UID/GID `65532`, read-only root, tmpfs, all capabilities dropped and `no-new-privileges`. Two independent `/login` responses each returned 200 and showed:

- a 44-character Base64 value decoding to 32 bytes;
- the header nonce matching the response meta tag and every script element;
- a distinct nonce between requests;
- `script-src-attr 'none'`;
- exactly one `'unsafe-inline'`, confined to `style-src-attr`;
- clean application logs.

The temporary container and image were removed. This smoke proves the image can run under those externally imposed constraints; the Dockerfile does not itself set a non-root `USER`, and the HTTP development override is not production TLS evidence.

## Remaining work and disposition

- Remove or refactor dynamic style attributes before removing the bounded `style-src-attr 'unsafe-inline'` exception.
- Add an explicit browser CSP-violation/negative-execution journey and independent security review.
- Qualify the exact production HTTPS/reverse-proxy deployment, including headers and report handling.
- Complete live Keycloak lifecycle, accepted identity linking/recovery, database failover/load/key-rotation drills, distributed limiting, refresh-token reuse detection, trusted-proxy identity and MFA/step-up. Encrypted shared multi-instance session/token custody and revocation are implemented subsequently by `1fabb2d` but are not independently accepted.
- Run broad real-role UAT and the deferred clean-target ARM64 qualification.

Product, release, independent QA/UAT and GA remain **NO-GO / UNVERIFIED**.

## Recovery

This change mutates no Manager database, DNS provider, Agent desired state, certificate or serving generation. A rejected console rollout may restore the preceding BFF image and restart the console, which invalidates process-local sessions and requires login again. Recovery must not restore browser bearer storage or weaken cookie, CSRF/origin, RBAC or server-side token-custody controls.
