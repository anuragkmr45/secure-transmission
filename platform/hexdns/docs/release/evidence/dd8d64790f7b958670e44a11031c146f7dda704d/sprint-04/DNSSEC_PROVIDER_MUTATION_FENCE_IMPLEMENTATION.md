---
title: HexDNS Sprint 04 DNSSEC provider-mutation fence implementation
status: bounded-candidate
scope: HDNS-B0011 fenced DNSSEC enable and disable at source cc702a91fe6527ca3bfc1817bbbc6bc4ff4a4ff4
owner_role: Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-16
supersedes: []
related_requirements: [BRD-MAT-004, PRD-MAT-004, FRD-MAT-004, NFR-MAT-004, TRD-MAT-004, GA-MAT-004]
related_adrs: [ADR-0022, ADR-0023]
---

# DNSSEC provider-mutation fence implementation

## Outcome and boundary

Commit `7bfe00b60fb3f3dfde09066166e2cbbabf434314` routes DNSSEC enable and disable through the durable per-zone compatibility-provider fence before any PowerDNS mutation. The attempt binds the canonical DNSSEC target state, canonical Manager zone metadata, provider identity and operation. A successful response requires both an exact provider DNSSEC-status read-back and exact zone-metadata read-back before Manager DNSSEC policy/status/key/trust-anchor projections are persisted.

Migration 036 adds an optional bounded idempotency key to the durable attempt and a per-zone unique partial index. A completed exact retry loads and verifies the current Manager DNSSEC projection, reconstructs the retained provider result and returns the same API `data` without a second provider call. Reusing the key for changed input conflicts. Concurrent same-key requests produce one provider dispatch; an in-flight, failed or ambiguous attempt is never redispatched.

No OpenAPI route or request/response schema changed: enable/disable already accepted the shared mutation header and returned the existing DNSSEC response shapes, while the API error envelope already allowed the strengthened field error and conflict codes. Route parity therefore remains `190/190`; this slice changes execution guarantees and persistence, not the public operation inventory.

Read-back, remote-response or Manager-persistence uncertainty retains an `ambiguous` attempt and blocks later covered mutations. Authorized reconciliation can release it only when fresh provider state and the complete current Manager DNSSEC projection both match the retained expectation. No force-clear or blind mutation replay was added.

Classification: `VERIFIED_CODE`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_POSTGRESQL`, `VERIFIED_LAB`, `VERIFIED_RUNTIME`, `PARTIAL`.

The correction is not a cross-system transaction: PostgreSQL and PowerDNS still cannot commit atomically. The canonical DNSSEC fence hash covers zone name plus enabled/signed state, not public key or trust-anchor bytes. DNSSEC key custody, rollover, parent DS publication and independent resolver validation remain outside this slice. `HDNS-B0011` remains **In Progress**.

## Test-first and review evidence

Expected-red coverage first failed to compile because the canonical DNSSEC state hash did not exist. After the initial fence implementation, the successful-retry test proved the provider enable, status and zone-read functions were each called twice. The durable idempotency implementation reduced those calls to one. The response assertion was deliberately scoped to the full `data` object because request-envelope identifiers and timestamps are expected to differ across HTTP requests.

Senior review added concurrent same-key API and PostgreSQL race coverage. The final tests prove:

- enable and disable reserve the zone before provider mutation;
- exact provider status and zone metadata are required before success;
- read-back mismatch and Manager persistence failure retain quarantine;
- first change-set opt-in cannot race an in-flight DNSSEC mutation;
- exact successful replay returns the retained semantic result without provider access;
- changed operation/key reuse, unsafe keys and concurrent in-flight reuse fail closed;
- two PostgreSQL starters with one zone/key have one winner;
- reconciliation also requires the matching Manager policy, status, keys and trust-anchor projection; and
- API, audit and database acceptance tests do not expose the idempotency key, private key material or provider bodies.

Evidence:

- `services/manager-api/internal/api/dnssec.go`
- `services/manager-api/internal/api/dnssec_provider_fence.go`
- `services/manager-api/internal/api/dnssec_provider_fence_test.go`
- `services/manager-api/internal/api/provider_mutation_reconciliation.go`
- `services/manager-api/internal/dns/canonical.go:75-81,297-315`
- `services/manager-api/internal/dns/canonical_test.go`
- `services/manager-api/internal/store/zone_provider_mutation.go`
- `services/manager-api/internal/store/zone_provider_mutation_postgres.go`
- `services/manager-api/internal/store/zone_provider_mutation_test.go`
- `services/manager-api/internal/store/zone_provider_mutation_postgres_integration_test.go`
- `services/manager-api/migrations/036_zone_provider_mutation_idempotency.sql`
- `scripts/dev/lab-zone-change-set-qa.sh`

## Developer, PostgreSQL and runtime gates

The implementation and exact checkpoint passed:

```text
make fmt-check
make test-manager
make lint
make build-manager
make lab-zone-change-set-qa
make frontend-quality-image
make frontend-quality-all
make test-regression
make test-security
make contract-check-strict
make lab-dnssec-smoke
git diff --check
```

The fresh PostgreSQL zone/change-set harness migrated through all 36 migrations and exercised the migration-031-to-036 upgrade, historical migration-033 repair, DNSSEC/provider one-winner races, exact replay, invalid/duplicate-key database rejection, reconciliation, append-only/state-machine constraints, audit redaction and exact run-owned cleanup.

Full regression passed Manager and Agent suites, 18/18 API fixtures, PowerDNS/Unbound/dnsdist DNS checks, workflow publication, secure Agent delivery, Manager-restart service health, laboratory HA and the workflow scheduler. Scheduler run `t0370-cc702a91-1784221888-98364` passed `61/61` scenarios across all 36 migrations, retained mode-`0600` evidence at `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-cc702a91-1784221888-98364.json`, and cleaned to zero containers, networks and volumes. Its JSON SHA-256 is `8cc158eb6790bc46080bc377350b7b803d249eaab0f4158f36701565a7545a01`.

The dedicated security gate passed log redaction, security hardening, audit integrity, compliance, identity and high-confidence secret scanning. Strict contract validation passed `190/190` OpenAPI route parity, `13/13` version projections and `11/11` Compose renders. The existing 362 non-strict runtime-hardening findings remain open. The DNSSEC lab smoke passed its disabled-by-default policy and reported live PowerDNS state as `not_signed`; it does not prove production signing or rollover.

## Exact frontend and BFF evidence

Exact source `cc702a91fe6527ca3bfc1817bbbc6bc4ff4a4ff4` passed `make frontend-quality-all` as `t0395-cc702a91-96851`: all 36 migrations, client and SSR builds, lint across 181 files with zero errors and 16 warnings, artifact/browser-secret scans and `142/142` API/mock browser contracts with zero skipped, flaky or unexpected outcomes. The opaque BFF and Keycloak contracts proved the browser used the session cookie and did not retain or send a bearer token.

Frontend identities:

- retained local evidence: `.hexdns-airgap-work/frontend-quality-evidence/t0395-cc702a91-96851.json` (mode `0600`)
- retained JSON SHA-256: `ee7d7e61732044324b82a6281166209b3bb0ffc52d505e75e43ff89c254b3bc2`
- source fingerprint: `69f3afc39079e241223a98494271f8f5e8062bd65f3c47f09ecc71ec96696a60`
- source context SHA-256: `29601998a8c160e61584fdd99ea011ccc42bd3cde2ed4156a77ff0ace3110569`
- quality image: `sha256:ada8f56c5f6ed6152eaf4992321768b59a96d99d390fb113ad51ec07b9b58332`
- Manager image: `sha256:d8e717ff368500da5fceecf2213c6300dfe21250aead3714d59226ac036c6db4`
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`
- duration: 387 seconds
- cleanup: zero project/runner containers, networks and volumes; source unchanged

This is supported same-daemon ARM64 evidence, not the deferred T0398 clean-target/offline import qualification.

## Explicit remaining gaps

- Workflow zone creation and Agent publication still do not use this compatibility fence.
- PowerDNS does not enforce an Agent zone generation, epoch, renewable writer lease or fencing token.
- DNSSEC canonical fencing does not bind public key/trust-anchor bytes; lifecycle and rollover need a separately versioned contract.
- Read-back is synchronous from the mutating Manager to the same provider, not an independent primary/secondary/resolver observer.
- Manager projection persistence spans multiple Manager transactions after the provider operation. Partial local failure is quarantined but not cross-system atomic.
- No multi-Manager/database-failover, stale-primary fencing, independent DNSSEC validation or newer-generation forward-recovery proof exists.
- Broad `make test-uat` remains unfinished, and T0398 remains deferred/Blocked pending a suitable initially empty ARM64 target.

Product, release and GA remain **NO-GO / UNVERIFIED**.

## Evidence markers

```text
implementation_sha=7bfe00b60fb3f3dfde09066166e2cbbabf434314
qa_contract_fix_sha=cc702a91fe6527ca3bfc1817bbbc6bc4ff4a4ff4
quality_source_sha=cc702a91fe6527ca3bfc1817bbbc6bc4ff4a4ff4
review=accepted
dev=pass
qa=pass: bounded Manager/PostgreSQL DNSSEC fence and exact replay
regression=pass
security=pass
uat=partial: disabled-by-default control-plane smoke only
recovery=partial: exact same-provider success reconciliation; forward recovery open
product=NO-GO / UNVERIFIED
```
