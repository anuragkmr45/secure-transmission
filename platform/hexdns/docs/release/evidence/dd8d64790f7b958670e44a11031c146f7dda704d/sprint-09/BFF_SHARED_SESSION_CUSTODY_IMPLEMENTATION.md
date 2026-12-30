---
title: BFF Encrypted Shared Session Custody Evidence
status: in-progress-candidate
scope: HexDNS Version 1 console BFF PostgreSQL session, OIDC transaction, and token custody
owner_role: Security Engineer and Platform Engineer
last_reviewed_sha: 1861098
last_reviewed_date: 2026-07-18
supersedes: []
related_requirements: [PRD-FUNC-001, PRD-MAT-010, FRD-MAT-010, NFR-MAT-010, TRD-MAT-010, GA-MAT-010]
related_adrs: [ADR-0029]
---

# BFF Encrypted Shared Session Custody Evidence

## Outcome

Commit `1fabb2d79e495eed8d925184b738a47bb6f5eeee` replaces production process-local BFF session and Keycloak-token custody with an encrypted shared PostgreSQL store. The browser still receives only random opaque cookie values. Keycloak access, refresh and ID tokens and the Manager bearer remain server-side.

The implemented boundary provides:

- SHA-256 hashes, never raw browser cookie or OIDC transaction values, as database keys;
- AES-256-GCM application-layer encryption for local/OIDC session payloads and provider tokens;
- authenticated data binding the payload schema, key hash, row kind, authentication mode, revision, expiry metadata and encryption-key ID;
- one active write key plus retained decrypt-only keys, allowing bounded key rotation without rewriting every row at once;
- shared sessions, logout revocation, one-time OIDC transaction consumption, login reservations and capacity reclamation across BFF replicas;
- row locks and one database transaction around refresh-token rotation, OIDC consumption and session mutation;
- a transaction-scoped advisory lock around expiry reclamation and capacity admission;
- a startup-audited least-privilege PostgreSQL role, private non-symlink credential/key/TLS files, certificate-verified database TLS and bounded database work;
- fail-closed behavior for missing state, wrong key, ciphertext/metadata tamper, database/store failure and excess database privilege.

This closes the shared server-side custody implementation gap only. `HDNS-B0008` remains In Progress because live Keycloak, accepted identity linking/recovery, database failover/load/key-rotation drills, refresh-token reuse detection, distributed abuse limiting, MFA/step-up, independent QA/UAT and production monitoring remain open.

## Schema and ownership evidence

`services/manager-api/migrations/038_bff_encrypted_session_state.sql` creates `bff_session_state` with three row kinds: `session`, `oidc_transaction` and `login_reservation`. It constrains key hashes, key identifiers, revision, nonce/tag/ciphertext sizes, authentication modes and idle/absolute expiry relationships; expiry indexes support bounded reclamation. `PUBLIC` receives no table privilege.

The table is a BFF-owned projection in the Manager PostgreSQL database. It does not make tokens part of Manager domain state, audit state, DNS desired state or PowerDNS serving state. The Manager migration owner creates the schema; the runtime BFF role receives only `SELECT`, `INSERT`, `UPDATE` and `DELETE` on this table.

Evidence:

- `services/manager-api/migrations/038_bff_encrypted_session_state.sql`
- `services/manager-api/internal/migrate/migrations_test.go`
- `deploy/onprem/postgres/provision-bff-session-role.sql`
- `hexdns-console/server/bff-session-store.mjs`: `createPostgresBffSessionStore` and `assertReady`

## Cryptographic and integrity boundary

`createBffSessionPayloadCodec` generates a fresh 12-byte nonce for each encryption, uses AES-256-GCM, and stores a 16-byte authentication tag. The authenticated data includes the encryption-key ID as well as row identity and security metadata. Consequently, swapping ciphertext between rows, changing kind/auth mode/revision/expiry, or relabelling a retained key as the active key fails authentication.

The keyring accepts one to eight canonical 32-byte keys. The first key is active for new writes; retained keys decrypt existing rows. Key material is loaded from a private regular non-symlink file and is not stored in the repository, database, image layer, ordinary environment, command line or evidence.

Evidence:

- `hexdns-console/server/bff-session-store.mjs`: `parseBffSessionKeyring`, `createBffSessionPayloadCodec`, `additionalAuthenticatedData`
- `hexdns-console/server/bff-session-store.test.mjs`: encryption, tamper, row-swap, metadata-replay, retained-key and malformed-keyring cases
- `deploy/onprem/images/console-server.mjs`: production store and private-file construction
- `deploy/onprem/docker-compose.vm1-management.yml`: read-only secret/TLS mounts and PostgreSQL-store defaults

No HSM/KMS integration or split-custody ceremony is qualified. The current file keyring is an operational prerequisite, not evidence of production key custody.

## Concurrency, capacity, and failure behavior

The PostgreSQL adapter uses `SELECT ... FOR UPDATE` for session resolution/mutation, logout take-and-delete, OIDC transaction consumption and reservation-to-session completion. Refresh performs the provider call inside the bounded session mutation transaction so a second replica cannot rotate the same refresh token concurrently. This deliberately occupies one pool connection and row lock for at most the bounded provider request; it is a tradeoff that still requires load and provider-latency qualification.

Admission takes a transaction-scoped advisory lock, deletes expired rows, counts the remaining shared rows and rejects at the configured capacity. OIDC state consumption changes the same locked row into a reservation before provider exchange. Callback completion changes the reservation into the new session atomically. Store errors fail closed without forwarding a retained bearer.

Evidence:

- `hexdns-console/server/bff-session-store.mjs`: `createPostgresEntry`, `selectEntryForUpdate`, `withTransaction`, `consumeOidcTransaction`, `completeSession`, `mutateSession`, `takeSession`
- `hexdns-console/server/bff-session.mjs`: shared-store login, callback, refresh, API forwarding and logout orchestration
- `hexdns-console/server/bff-session.test.mjs`: cross-handler persistence/revocation, one-time callback, serialized refresh and store-failure cases
- `hexdns-console/server/bff-session-postgres.test.mjs`: real PostgreSQL encryption, capacity, concurrency, restart, tamper, privilege and key-rotation cases

## Least privilege, TLS, and bounded database work

Production startup requires the configured login role to inherit only the fixed `hexdns_bff_session_runtime` capability role. `assertReady` rejects superuser, role/database creation, replication, RLS bypass, public schema creation, unrelated role membership, unrelated relation/sequence access, excess table privilege or missing schema/table access. The provisioning SQL is idempotent, rejects inherited roles or owned objects on the capability role, revokes broad rights and grants only the four required operations.

Production defaults require `verify-full` database TLS with a private CA file. Database URL, keyring, password and TLS inputs are private regular files with mode `0600` and no symlink. Connection, idle, query, statement, lock and idle-in-transaction timeouts plus bounded pool size prevent unbounded database waits.

Evidence:

- `deploy/onprem/postgres/provision-bff-session-role.sql`
- `hexdns-console/server/bff-session-store.mjs`: `assertReady`
- `deploy/onprem/images/console-server.mjs`
- `deploy/onprem/images/console.Dockerfile`
- `deploy/onprem/docker-compose.vm1-management.yml`
- `hexdns-console/server/bff-session-store.test.mjs`
- `hexdns-console/server/bff-session-postgres.test.mjs`
- `scripts/quality/tests/test_validators.py`: fixed-role provisioning contract

## Test-first and review corrections

The focused integrity test was first made to fail when the same bytes were presented through a different retained-key alias. Binding the encryption-key ID into authenticated data corrected that relabelling weakness. The live PostgreSQL privilege test was then made to fail by granting the runtime role access to `audit_events`; startup auditing was strengthened to reject any unrelated relation or sequence privilege, including column privileges. The fixed role SQL received a static negative contract so later broad grants cannot silently replace the least-privilege shape.

These expected-red findings were corrected without weakening timeouts, assertions, test selection, cookie policy, CSRF/origin checks or browser-secret scans.

## Focused and cross-layer results

At exact committed source `1fabb2d79e495eed8d925184b738a47bb6f5eeee`:

- fresh PostgreSQL BFF custody integration: 6/6 pass;
- focused BFF/OIDC Node tests: 35/35 pass;
- all 38 Manager migrations: pass;
- Manager and Agent unit suites and builds: pass at their recorded source scope;
- route/version/Compose contracts: 190/190 routes, 13/13 version projections and 11/11 Compose renders; non-strict runtime-hardening findings remain open;
- complete security target: pass for log redaction, password/session/token hardening, break-glass default, audit integrity, compliance, identity and high-confidence secret scanning.

The PostgreSQL cases prove encrypted-at-rest application payloads, shared restart/replica behavior, capacity serialization, single refresh, one-time transactions, tamper denial, active/retained key behavior, fail-closed excess privilege and no unrelated table access. They use a fresh disposable PostgreSQL fixture and a dedicated test runtime role.

The current `make security-hardening-smoke` harness also runs under an isolated
generated Compose project and removes its labeled containers, volumes, and
network on both success and failure. The bounded smoke passed at source
`1861098`; this is test-environment hygiene evidence and does not expand the
production BFF/session acceptance boundary.

## Exact Docker aggregate and flake disposition

The first same-source aggregate is rejected evidence. It completed 141 browser contracts and required one retry when the API-mode mock-isolation page initially remained `data-hydrated=false`. The harness correctly classified that result as flaky and retained no accepted result.

The exact mock-isolation case was then executed in the same approved read-only, network-disabled quality image 20 times with retries disabled. All 20 passed without source, test, timeout or assertion changes. This supports transient suite pressure as the bounded diagnosis; it does not erase or promote the rejected run.

The subsequent complete aggregate passed cleanly:

- source: `1fabb2d79e495eed8d925184b738a47bb6f5eeee`;
- run/project: `t0395-1fabb2d7-64024` / `hexdns_frontend_1fabb2d7_t0395-1fabb2d7-64024`;
- all 38 migrations;
- PostgreSQL BFF custody 6/6;
- focused BFF/OIDC 35/35;
- client and SSR production builds;
- dedicated error-page 2/2 and CSP/SSR 5/5;
- lint across 188 files with zero errors and 16 warning-class findings;
- 142/142 API/mock browser contracts with zero skipped, flaky or unexpected outcomes;
- artifact/browser-secret scans, source-stability and version checks: pass;
- retained JSON: `.hexdns-airgap-work/frontend-quality-evidence/t0395-1fabb2d7-64024.json`;
- retained JSON SHA-256: `ba2deb4043283fc1d286cf4859c0e71d4c504ecdf5da8dc13235f59387bb82f2`;
- source fingerprint: `7d099782057ed310e296f81dea1d7a9f5e89b1911ce5409abab27c9b3e692fcc`;
- frontend context SHA-256: `1ab60e5feb73ad3144e55eaaffb56f063db4ab5bed7d41d293a9696eb68c482c`;
- quality image: `sha256:eb80ed4519f7798834f6fc4cb6e3d22abfb4d89071026255ad4b461e2d17520e`;
- Manager image: `sha256:4e17998eb1ed0b87318c512febcdd85fbe2e36c8f08987f5af99b0cf072e1b89`;
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`;
- duration: 357 seconds;
- built-in and independent exact-project cleanup: zero containers, volumes or networks.

This is accepted same-daemon implementation/regression evidence. It is not independent QA, broad UAT, live Keycloak, clean-target T0398, production, release or GA evidence.

## Rotation and recovery

For planned key rotation, prepend the new key to the private keyring and retain every key still referenced by `bff_session_state.encryption_key_id`. Restart instances in a bounded rollout and verify startup/read/create/logout behavior. New or mutated rows use the active key. Remove an old key only after no row references it or after intentionally revoking/deleting those sessions.

If a BFF release must be rolled back, first disable admission, revoke/delete shared sessions and provider grants, and deploy a predecessor that preserves the browser-bearer-free invariant. Rolling back to a process-local store intentionally logs out all users; it must never restore `localStorage` bearer custody. A lost required encryption key makes its rows undecryptable; delete/revoke those sessions and require reauthentication rather than bypassing integrity checks.

No DNS provider, Agent desired state, certificate, PowerDNS database or serving generation is mutated by this feature.

## Open before acceptance

- Live Keycloak authorization, refresh, logout, error and role-lifecycle journeys.
- Independently reviewed subject verification/linking and break-glass recovery ceremony.
- PostgreSQL failover, stale-primary exclusion, pool saturation, provider-latency, load and soak tests.
- Executed encryption-key rotation, loss, backup/restore and disaster-recovery drills.
- Refresh-token reuse detection and provider-supported token-family response.
- Distributed authentication/API abuse limiting and a trusted-proxy identity contract.
- MFA/step-up for privileged operations.
- Independent security QA, real-role UAT and production monitoring/alerting.
- Removal or independent acceptance of the isolated `style-src-attr 'unsafe-inline'` exception.
- T0398 clean-target offline qualification on an initially empty ARM64 daemon or VM.

Product, release, independent QA/UAT and GA remain **NO-GO / UNVERIFIED**.
