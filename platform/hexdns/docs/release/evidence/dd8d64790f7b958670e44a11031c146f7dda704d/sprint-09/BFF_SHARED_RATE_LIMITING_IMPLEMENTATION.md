---
title: BFF Shared PostgreSQL Rate-Limit Evidence
status: in-progress-candidate
scope: HexDNS Version 1 shared BFF login and authenticated-API abuse controls
owner_role: Security Engineer and Platform Engineer
last_reviewed_sha: 9e27b4ec8eca646bac330392ad8ffe760b064d50
last_reviewed_date: 2026-07-17
supersedes: []
related_requirements: [PRD-FUNC-001, PRD-MAT-010, FRD-MAT-010, NFR-MAT-010, TRD-MAT-010, GA-MAT-010]
related_adrs: [ADR-0029]
---

# BFF Shared PostgreSQL Rate-Limit Evidence

## Outcome

Commits `3219c2d` and `9e27b4e` replace the production BFF's process-local authentication/API budgets with fixed-window state shared through PostgreSQL. Local login, OIDC initiation, and bootstrap share one direct-socket-peer budget; authenticated Manager API forwarding uses a separate opaque-session budget. Logout remains available.

The browser still receives only the short-lived opaque Secure/HttpOnly/SameSite cookie. The BFF derives database identifiers with HMAC-SHA-256 and an independent 32-byte secret; raw peer addresses and opaque session values are not stored. Storage failure returns a generic no-store `503` before credentials or tokens are forwarded. Budget denial returns no-store `429 BFF_RATE_LIMITED` with `Retry-After`.

This closes the bounded shared-budget implementation gap only. `HDNS-B0008` remains In Progress because live Keycloak lifecycle, trusted-proxy identity, adaptive throttling, account lockout, HMAC-key rotation qualification, database failover/load, MFA/step-up, independent QA/UAT, and production monitoring remain open.

## Schema, ownership, and least privilege

Migration `039_bff_shared_rate_limits.sql` creates `bff_rate_limit_state`, keyed by `(scope, key_hash)`, with constrained `login` and `api` scopes, positive counters, fixed expiry, timestamps, and an expiry index. `PUBLIC` receives no table privilege. This is an operational BFF projection in the Manager PostgreSQL database; it is not identity, authorization, audit, desired-state, or PowerDNS serving state.

The fixed `hexdns_bff_session_runtime` capability role receives only `SELECT`, `INSERT`, `UPDATE`, and `DELETE` on `bff_session_state` and `bff_rate_limit_state`. Startup rejects missing rights or access to any unrelated relation, column, sequence, role, schema, or database capability.

Evidence:

- `services/manager-api/migrations/039_bff_shared_rate_limits.sql`
- `deploy/onprem/postgres/provision-bff-session-role.sql`
- `hexdns-console/server/bff-session-store.mjs`: PostgreSQL readiness audit and `consumeRateLimit`
- `hexdns-console/server/bff-session-postgres.test.mjs`: real-role and excess-privilege cases

## Enforcement and concurrency

The PostgreSQL store uses database `clock_timestamp()` for window expiry so replica host-clock disagreement does not create different budgets. Existing keys use row locking. A transaction-scoped advisory lock per scope serializes first-key admission and capacity accounting when no row exists. Expired rows are reclaimed before capacity is checked, and capacity is bounded per scope.

The BFF awaits the store decision before local credential verification, OIDC redirection, bootstrap, or authenticated token forwarding. Different handlers and different PostgreSQL pools therefore share one budget. Forwarded address headers are ignored; only the direct socket peer contributes to the pre-session key.

Evidence:

- `hexdns-console/server/bff-session.mjs`: login/API scopes, direct-peer derivation, fail-closed enforcement
- `hexdns-console/server/bff-session-store.mjs`: row/advisory locks, database-clock expiry, capacity and reclamation
- `hexdns-console/server/bff-session.test.mjs`: sharing, spoofing, denial, logout, and storage-failure behavior
- `hexdns-console/server/bff-session-postgres.test.mjs`: cross-pool budgets, concurrency, database clock, and bounded capacity

## Identifier privacy and secret custody

`HEXDNS_BFF_RATE_LIMIT_HASH_KEY_FILE` names a private, bounded, regular non-symlink file containing one canonical Base64-encoded 32-byte value. It is a domain-separated HMAC key and must not reuse an AES session-encryption key. Every replica must use the same value or the deployment will split its budgets. Secret material is not stored in source, ordinary environment values, database rows, logs, or retained evidence.

Rotating this key starts a new identifier namespace. Old rows remain unreadable as client identities but consume capacity only until their fixed windows expire and reclamation removes them. The repository has no overlap keyring for rate-limit identifiers, so an operational rotation drill is still required.

Evidence:

- `hexdns-console/server/bff-session-store.mjs`: canonical key parsing and domain-separated HMAC derivation
- `deploy/onprem/images/console-server.mjs`: private-file loading
- `deploy/onprem/docker-compose.vm1-management.yml`: read-only secret mount
- `deploy/onprem/.env.example`: production file-path configuration

## Test-first and rejected-run disposition

Expected-red tests first proved that separate handlers and BFF processes could exceed the old process-local budget. The corrected implementation added shared PostgreSQL decisions, concurrency serialization, database-clock expiry, HMAC identifiers, bounded capacity, direct-peer spoof resistance, least-privilege denial, and storage-failure denial.

The first aggregate at source `3219c2d` is rejected evidence. Its PostgreSQL cases passed 8/8 and focused BFF/OIDC tests passed 39/39, but lint found 29 formatting errors. The artifact scanner also rejected an error artifact containing a test-only bearer fixture because ESLint's error JSON included full test source. No production bundle bearer exposure was found. Formatting-only commit `9e27b4e` corrected the gate without changing tests, assertions, behavior, or security policy.

## Exact accepted evidence

At exact source `9e27b4ec8eca646bac330392ad8ffe760b064d50`:

- run/project: `t0395-9e27b4ec-85283` / `hexdns_frontend_9e27b4ec_t0395-9e27b4ec-85283`;
- all 39 Manager migrations: pass;
- fresh PostgreSQL BFF integration: 8/8 pass;
- focused BFF/OIDC tests: 39/39 pass;
- error-page tests: 2/2 pass; CSP/SSR tests: 5/5 pass;
- client and SSR production builds: pass;
- lint across 188 files: zero errors and 16 warning-class findings;
- API/mock browser contracts: 142/142 pass with zero skipped, flaky, or unexpected outcomes;
- artifact/browser-secret scans, source-stability, and exact cleanup: pass;
- retained JSON: `.hexdns-airgap-work/frontend-quality-evidence/t0395-9e27b4ec-85283.json`;
- retained JSON SHA-256: `f568c0450faf6756d3c9e090c312f7853f105a43e898e9b0084d97e856ae3983`;
- source fingerprint: `ecb06ec78ec46f2e307e4a88fad6350b313f3820444adc523c77a7d3d3534ec9`;
- frontend context SHA-256: `198c3ff47b6701f84b77db98202d675c88440f40f0f444645543f98382502b14`;
- quality image: `sha256:4e66f8f7b7f23451e34523d54aa03a4c64edfe712ca82eb82838d90f8068e733`;
- Manager image: `sha256:948ae73ad022781533ac424a38a6f72f71050265a24b03ccac7103537c1b70b8`;
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`;
- duration: 357 seconds;
- independent exact-project cleanup: zero containers, networks, or volumes.

This is accepted same-daemon implementation/regression evidence. It is not independent QA, broad UAT, live Keycloak, clean-target T0398, production, release, or GA evidence.

## Recovery and open acceptance work

A database outage fails BFF login and authenticated API forwarding closed but does not affect DNS serving. Rolling back to the explicitly allowed memory store logs users out and loses shared budgets; it must never restore browser bearer storage. A rate-limit HMAC-key replacement must be consistent across replicas and intentionally begins fresh budgets.

Open acceptance work includes:

- live Keycloak authorization, refresh, logout, outage, and signing-key rotation;
- trusted-proxy client identity without accepting spoofed forwarded headers;
- adaptive/progressive throttling, account lockout policy, and abuse correlation;
- database failover, pool saturation, load/soak, alerting, and HMAC-key rotation drills;
- refresh-token reuse detection, MFA/step-up, and accepted identity-linking/recovery ceremonies;
- independent security QA, real-role UAT, production monitoring, and T0398 clean-target ARM64 qualification.

Product, release, independent QA/UAT, and GA remain **NO-GO / UNVERIFIED**.
