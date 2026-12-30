---
title: BFF OIDC Invalid-Grant Containment Evidence
status: in-progress-candidate
scope: Conservative server-side OIDC invalid-grant session containment and redacted operational signaling for HexDNS Version 1
owner_role: Security Engineer
last_reviewed_sha: 8335c38d5dffc46e1791a430a0f7a7678d2aac44
last_reviewed_date: 2026-07-17
supersedes: []
related_requirements: [PRD-FUNC-001, PRD-FUNC-025, PRD-MAT-010, FRD-MAT-010, NFR-MAT-010, TRD-MAT-010, GA-MAT-010]
related_adrs: [ADR-0029]
---

# BFF OIDC invalid-grant containment implementation

## Outcome and bounded scope

Commit `ad0edb1e308873f6f46aaf8f78e9deb078a07989` keeps every Keycloak access, refresh, and ID token in the BFF's encrypted server-side store. The browser continues to receive only the short-lived `__Host-hexdns_session` cookie and a generic `SESSION_REFRESH_FAILED` response when refresh fails.

The OIDC client classifies only an exact HTTP `400` JSON object containing `error: "invalid_grant"` as `OidcRefreshTokenRejectedError`. That result transactionally removes all BFF OIDC sessions that match the same canonical issuer and exact provider subject. Other provider failures, including outages, non-400 responses, malformed bodies, and an untyped `invalid_grant` string, remove only the requesting session. Unrelated subjects are preserved.

This is conservative invalid-grant containment. OAuth `invalid_grant` is intentionally broad and is not proof that a refresh token was replayed or reused. Provider-side refresh-token rotation/reuse evidence and an accepted compromised-session response workflow remain unimplemented and unqualified.

Commit `1ad67432f35fe8da92dbfcac5ff7a1737e5d53a0` adds one redacted operational signal after the identity-scoped store transaction has committed. The BFF hook receives only the fixed event type `bff.oidc.invalid_grant_containment` and an affected-session count. The production console writes an allowlisted JSON warning containing only schema version, observation time, severity, event type, and count. It never passes or logs issuer, subject, identity hash, cookie/session value, provider response, or access/refresh/ID token. A sink failure is contained and cannot prevent provider cleanup or change the generic browser response.

This process log is not a Manager audit event, a durable delivery record, a confirmed-compromise alert, or an operator-response workflow. Collection, alert routing, retention, correlation with independent Keycloak evidence, and a reviewed response runbook remain open.

Evidence:
- `hexdns-console/server/oidc-client.mjs:18-23,125-148` — typed rejection and exact response classification
- `hexdns-console/server/bff-session.mjs:297-308,685-716,767-781` — generic browser response, containment decision, and bounded provider cleanup
- `hexdns-console/server/bff-session.test.mjs:1442-1443` — typed rejection versus generic refresh-failure test double
- `hexdns-console/server/oidc-client.test.mjs:230-295` — exact and negative response classifications
- `hexdns-console/server/bff-session.mjs:301-319,792-798` — post-commit event emission, fixed payload, and fail-open logging boundary
- `deploy/onprem/images/console-server.mjs:59-69,230-238` — production allowlisted JSON warning and hook wiring
- `hexdns-console/server/bff-session.test.mjs:1080-1204` — exact event, sensitive-value exclusion, ordinary-outage silence, and sink-failure cleanup
- `hexdns-console/server/bff-session-postgres.test.mjs:566-667` — committed three-session PostgreSQL containment and exact event count

## Data, integrity, and concurrency boundary

Migration 041 adds a nullable, constrained `oidc_identity_hash` projection and a partial lookup index. It is a domain-separated SHA-256 digest of the canonical issuer and exact subject; raw tokens, issuer, and subject are not added to the projection. New OIDC rows bind the projection into AES-GCM authenticated data. Pre-migration OIDC rows with a `NULL` projection remain readable with the prior authenticated-data layout and are examined by exact decrypted subject during containment.

PostgreSQL containment takes a transaction-scoped advisory lock for the identity, row-locks candidate sessions, validates the encrypted identity, and deletes the matching rows in one transaction. The database deletion commits before provider revocation is attempted. Provider cleanup is best effort and bounded to four concurrent requests, so a provider outage cannot restore locally invalidated sessions.

Evidence:
- `services/manager-api/migrations/041_bff_oidc_identity_containment.sql:1-32` — nullable projection, constraint, partial index, and data classification comment
- `hexdns-console/server/bff-session-store.mjs:658-739` — projected metadata in PostgreSQL reads/writes and authenticated encryption
- `hexdns-console/server/bff-session-store.mjs:758-808` — per-identity advisory lock, legacy-row scan, row locks, exact validation, and atomic deletion
- `hexdns-console/server/bff-session-store.mjs:1358-1380` — projection/subject integrity checks and legacy compatibility
- `hexdns-console/server/bff-session-postgres.test.mjs:560-710` — projection, legacy compatibility, and tamper rejection

## Exact committed-source verification of the operational event

The behavior was committed as `1ad67432f35fe8da92dbfcac5ff7a1737e5d53a0`. The reviewed exact QA source was `8335c38d5dffc46e1791a430a0f7a7678d2aac44` with source fingerprint `61fb2e40f3fc7c56e396efd0560e23388ee8236b22a32ed75f197a1618d70de9` and build-context fingerprint `4627ec24685a0384af5704683107e27f30fc2afc1d91b4c79beb4c85e6f38158`.

Expected-red unit and production-wiring checks first failed because no event was emitted or wired. The first full aggregate is rejected evidence because independent QA found a test-scope `ReferenceError` in the new PostgreSQL event assertion before browser execution. Commit `8335c38` corrected only that test scope and its reviewed manifest entry. `make frontend-quality-all` then completed as run `t0395-8335c38d-75378`:

- all 41 Manager migrations and PostgreSQL BFF integration tests: 14/14;
- focused BFF/OIDC tests: 62/62;
- client and SSR builds, error contracts 2/2, and CSP/SSR contracts 6/6;
- lint across 188 files: zero errors and 16 pre-existing warnings;
- browser/API/mock contracts: 143/143, with zero skipped, flaky, or unexpected outcomes;
- artifact, token-storage, secret, and cleanup checks passed.

Retained evidence is `.hexdns-airgap-work/frontend-quality-evidence/t0395-8335c38d-75378.json` with SHA-256 `0c22ecd4340ce44637091ce8e9f282af41e08618257811516480039b7e96b426`. Exact images were Manager `sha256:ef723d8c2fd71f22ccc4bc0d1ce3e56e7dd248e2ab9c29669c183b950c95faa5`, frontend quality `sha256:dbfb0d82c7639fcef16c81b7cfd57521d3120f982dbff145c4fda34c53b3223f`, and PostgreSQL `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.

`make test-security` passed log redaction, security hardening, audit integrity, compliance, identity, and secret scanning. After the documented `make lab-up` prerequisite, `make test-regression` passed the complete Manager and Agent suites, 18 API fixtures, PowerDNS/Unbound/dnsdist UDP/TCP checks, external-recursion refusal, provider and governed workflow paths, signed Agent application, restart health, two-site HA, and scheduler QA 61/61 across all 41 migrations. Scheduler evidence `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-8335c38d-1784280278-79757.json` has SHA-256 `4a800f1306488c150ef579fc7c96f9ed304fc43f916a0046bdf9321d96af3a22`. `make lab-down` removed the lab containers and network.

## Rollout and rollback

Apply migration 041 before the new BFF image. Every new replica must share the same session-encryption keyring and use the least-privilege BFF database role. The new implementation reads legacy `NULL` identity projections, but a mixed deployment containing old replicas is not qualified because old replicas do not participate in the identity advisory-lock protocol.

To roll back, deploy the prior BFF image, delete or revoke affected BFF sessions through an approved operational procedure, and require reauthentication. The nullable column and partial index may remain; destructive schema rollback is unnecessary. Never restore browser bearer-token storage. This change does not mutate DNS desired state, serving state, PowerDNS, Unbound, or dnsdist.

## Acceptance boundary and remaining work

This evidence is deterministic same-daemon implementation and regression evidence. It does not establish live Keycloak authorization/refresh/logout behavior, provider refresh-token reuse detection, log collection/alert delivery/retention, a confirmed-compromise operator response, multi-replica rolling-upgrade safety, database failover or pool/load behavior, key-rotation recovery, live protected proxy/link behavior, MFA/step-up, independent identity UAT, production acceptance, or GA readiness.

No public Manager API or OpenAPI contract changed; the behavior is internal to the console BFF and its private PostgreSQL projection. `HDNS-B0008` therefore remains In Progress, `HDNS-T0444` remains Backlog, `HDNS-T0398` remains the sole deferred Blocked task, and product/release/GA status remains NO-GO / UNVERIFIED.
