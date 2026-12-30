---
title: HexDNS Sprint 04 zone provider mutation fence implementation
status: bounded-candidate
scope: HDNS-B0011 Manager compatibility provider fence at source bb9a576fc49d29d3c9f0168be761598bc439d861
owner_role: Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-16
supersedes: []
related_requirements: [BRD-MAT-004, PRD-MAT-004, FRD-MAT-004, NFR-MAT-004, TRD-MAT-004, GA-MAT-004]
related_adrs: [ADR-0022, ADR-0023]
---

# Sprint 04 zone provider mutation fence implementation

## Outcome and boundary

Commit `bb9a576fc49d29d3c9f0168be761598bc439d861` adds a durable per-zone reservation around covered Manager-to-provider mutations. Migration 033 records one attempt as `dispatching`, `succeeded`, `failed`, or `ambiguous`; a partial unique index allows at most one unresolved attempt per zone. The reservation and the zone change-set path serialize on the same Manager zone row, closing the previously documented race in which a remote provider call could pass its legacy pre-check immediately before first change-set opt-in.

The fence covers compatibility direct record upsert/delete, governed workflow record upsert/delete, workflow rollback record upsert/delete, compatibility zone create/update/delete, governed workflow zone update/delete, and ACME DNS-01 present/cleanup. The Manager records complete desired-state and zone-metadata hashes before dispatch and requires exact structured read-back before success. A provider error, missing/mismatched read-back, or failure to durably finalize the result quarantines the zone as ambiguous and prevents blind retry or a competing first change-set.

Classification: `VERIFIED_CODE`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_POSTGRESQL`, `VERIFIED_LAB`, `PARTIAL`.

This is not the target Agent-only writer. DNSSEC enable/disable, workflow zone creation, Agent publication, independent observation, operator reconciliation and newer-generation forward recovery remain outside this bounded correction. `HDNS-B0011` therefore remains **In Progress**.

## Test-first and review findings

Expected-red coverage established the missing guarantees before production code changed:

1. Store/API tests initially failed to compile because no durable provider-attempt contract existed.
2. A provider failure followed by the same mutation reached the provider again instead of remaining quarantined.
3. A first zone change set could commit while a legacy provider call was in flight.
4. Compatibility zone update returned success without exact read-back.
5. Senior review found that the desired-zone hash alone did not protect Manager-only zone-kind metadata; the expected-red build failed until a distinct canonical Manager-zone-metadata hash became mandatory.

The final implementation additionally preserves the safe dry-run lane: planning performs no provider reservation, mutation, or read-back.

Evidence:

- `services/manager-api/internal/api/rrset_preservation_test.go`
- `services/manager-api/internal/api/workflow_execution_atomicity_test.go`
- `services/manager-api/internal/store/zone_provider_mutation_test.go`
- `services/manager-api/internal/store/zone_provider_mutation_postgres_integration_test.go`
- `services/manager-api/internal/store/zone_change_set_postgres_integration_test.go`
- `services/manager-api/internal/dns/canonical_test.go`

## Durable contract and failure semantics

- `BeginZoneProviderMutation` validates the complete Manager state hash, canonical Manager zone-metadata hash, intended provider-state hash, zone/name/type scope and provider operation. It locks the Manager zone row, rejects an opted-in change-set zone and rejects another unresolved attempt before recording `dispatching` plus a redacted audit event.
- `FinishZoneProviderMutation` is idempotent only for an identical terminal result. Success requires the observed hash to equal the expected hash and a non-negative observed serial; exact zone absence legitimately records serial `0`. Known pre-effect failures may finish `failed`; any uncertain remote or local-finalization outcome finishes or remains `ambiguous`.
- `zone_provider_mutation_attempts_unresolved_idx` enforces one `dispatching` or `ambiguous` attempt per zone in PostgreSQL. Attempts store hashes, operation identity, serial, safe error code and timestamps, not RR values, provider response bodies, credentials or ACME challenge values.
- Startup changes stale `dispatching` attempts to `ambiguous` without provider replay. `HEXDNS_PROVIDER_MUTATION_RECOVERY_AFTER_SECONDS` defaults to 60, is constrained to 10–3600 seconds and must exceed the PowerDNS timeout by at least five seconds.
- Covered handlers return sanitized `502 DNS_APPLY_OUTCOME_UNKNOWN` for uncertain results. A later mutation or first change-set opt-in receives `409 ZONE_PROVIDER_MUTATION_UNRESOLVED` until reconciliation exists.
- Exact success read-back verifies complete RRset/absence or zone metadata. Compatibility direct record results retain observed hash, serial and time; workflow/rollback retain their existing durable per-item read-back evidence.

Evidence:

- `services/manager-api/migrations/033_zone_provider_mutation_fence.sql`
- `services/manager-api/internal/store/zone_provider_mutation.go`
- `services/manager-api/internal/store/zone_provider_mutation_postgres.go`
- `services/manager-api/internal/store/zone_change_set.go`
- `services/manager-api/internal/store/zone_change_set_postgres.go`
- `services/manager-api/internal/api/server.go`
- `services/manager-api/internal/api/acme_dns01.go`
- `services/manager-api/internal/api/workflow_recovery.go`
- `services/manager-api/internal/dns/canonical.go`
- `services/manager-api/cmd/hexdns-manager/main.go`
- `services/manager-api/internal/config/config.go`

## Developer, QA, regression and security evidence

The following passed against the implementation source:

```text
make test-manager
make test-agent
make lint
make fmt-check
make build-manager
make contract-check-strict
make api-contract-smoke
make quality-self-test
make test-security
make secret-scan
make lab-zone-change-set-qa
make frontend-quality-image
make frontend-quality-all
scripts/ci/verify-project-cleanup.sh hexdns_frontend_280c6313_t0395-280c6313-38372
git diff --check
```

The live PostgreSQL harness applied the populated 031-to-033 migration path and passed:

- one winner/one stale Manager change-set concurrency;
- one provider reservation winner and deterministic rejection of a concurrent mutation;
- rejection of first change-set opt-in while the provider attempt was in flight;
- ambiguous quarantine after an uncertain provider result and rejection of later mutation;
- stale Manager zone-metadata precondition rejection;
- append-only change-set history and the durable provider-attempt state machine;
- audit redaction; and
- exact cleanup with zero run-owned containers, volumes, and networks.

The complete Manager and Agent suites, formatting/vet/lint/build, strict `188/188` OpenAPI route parity, `13/13` version projections, `11/11` Compose renders, `18/18` API fixtures, `122/122` validator self-tests, log-redaction, security-hardening, audit-integrity, compliance, identity and secret scans passed. The existing 362 strict Compose runtime-hardening findings remain known and are not waived.

Exact committed source `280c6313bd7055a9339340fbb92bae2b7ccb143b` passed the supported Docker frontend aggregate as `t0395-280c6313-38372`: all 33 migrations, client and SSR builds, lint over 181 files with zero errors and 16 warnings, artifact/browser-secret scans and `142/142` API/mock browser contracts with zero skipped, flaky or unexpected outcomes. Opaque BFF session and Keycloak browser-bearer-free contracts remained green. Duration was 365 seconds; source was unchanged; cleanup found zero project/runner resources.

Frontend evidence identities:

- retained local evidence: `.hexdns-airgap-work/frontend-quality-evidence/t0395-280c6313-38372.json` (mode `0600`)
- retained JSON SHA-256: `96d64f52fde7d0db97b4aa7e861154d886654b033b8ac64b60dbf06f49bdc4aa`
- source fingerprint: `e3c602fe6c9b4aaf498c3699cea5d9896a1b9568be628c6bd94a2ebfdb96a30d`
- Manager image: `sha256:e9be6ab8d4a52c999d36e1a0a47ad76210d2b62895f774bec3178b5df12b2dfe`
- quality image: `sha256:f42c6b0754b79ca86e253d95fa8532b1db91119bc922dcd9a539f35661173577`
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`

## Explicit limitations and recovery

The supported recovery is quarantine, not automatic replay: stale `dispatching` becomes `ambiguous`, and later covered writes remain blocked. There is no operator reconciliation endpoint to inspect provider state and terminally resolve an ambiguous row, so an affected zone currently requires a future explicitly designed repair path rather than manual database mutation.

Workflow zone creation has no pre-existing Manager zone row to lock and remains outside the fence. DNSSEC enable/disable still uses its separate provider path. The Agent delivery channel and local PowerDNS writer do not consume this Manager provider reservation, zone epoch or fencing token. The observed result still comes from the same Manager/provider endpoint rather than an independent primary/secondary/resolver observer. There is no production multi-Manager/database-failover proof, no DNS client answer in this slice, and no newer verified generation for forward recovery.

T0398 clean-target ARM64 qualification remains deferred/Blocked. Product, release and GA remain **NO-GO / UNVERIFIED**.

## Evidence markers

```text
implementation_sha=bb9a576fc49d29d3c9f0168be761598bc439d861
quality_source_sha=280c6313bd7055a9339340fbb92bae2b7ccb143b
review=accepted
dev=pass
qa=pass: bounded Manager/PostgreSQL provider-fence contract
regression=pass
security=pass
uat=partial: no DNS-client, independent-observer, fleet or production journey
recovery=partial: fail-closed quarantine only; operator reconciliation and forward recovery open
product=NO-GO / UNVERIFIED
```
