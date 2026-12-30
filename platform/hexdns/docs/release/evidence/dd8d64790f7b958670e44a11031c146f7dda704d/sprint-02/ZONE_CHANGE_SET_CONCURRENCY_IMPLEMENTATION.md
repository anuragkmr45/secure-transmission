---
title: HexDNS Sprint 02 persisted zone change-set concurrency implementation
status: bounded-candidate
scope: HDNS-B0010 Manager desired-state generation and concurrency at source 29178d900c7fed3fcc7dc155fa0d87f96e038568
owner_role: Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-16
supersedes: []
related_requirements: [BRD-MAT-003, PRD-MAT-003, FRD-MAT-003, NFR-MAT-003, TRD-MAT-003, GA-MAT-003]
related_adrs: [ADR-0022, ADR-0023]
---

# Sprint 02 persisted zone change-set concurrency implementation

## Outcome and boundary

Commit `29178d900c7fed3fcc7dc155fa0d87f96e038568` adds a bounded Manager-side implementation of complete per-zone desired-state snapshots and optimistic concurrency. Migration 032 creates `zone_desired_states` as the latest managed projection and `zone_change_sets` as an append-only accepted-command ledger. Existing zones remain unmanaged until their first non-no-op change set; their generation-zero baseline is derived deterministically from all active scalar Manager record rows.

`GET /api/v1/zones/{id}/desired-state` requires `records:read` and returns the complete canonical projection. `POST /api/v1/zones/{id}/change-sets` requires `records:write`, an idempotency key, the exact current generation/hash, the `hexdns-zone-change-set-v1` schema and at most ten unique complete RRset replace/delete operations. `HEXDNS_ENABLE_ZONE_CHANGE_SETS` defaults false. A real accepted change increments exactly once; an equal after-state is a no-op without an increment; exact retry returns the retained result; stale before-state, changed idempotency reuse, projection tamper and underlying record drift fail closed without echoing record values.

This slice commits Manager PostgreSQL desired state only. It does not call PowerDNS, create an outbox or Agent task, allocate or observe an SOA serial, reload DNS services, query a DNS client, reconcile serving state or execute forward recovery. Routine Manager mutation lanes reject an opted-in zone, but a legacy remote provider call that passes its pre-check immediately before the first opt-in can still race the new Manager transaction. B0010 therefore remains `In Progress`; B0011 owns the common delivery and fenced-writer correction.

## Implemented contract

- `zone_desired_states` stores one positive current generation, desired hash, schema/canonicalizer versions and complete canonical JSON projection per opted-in zone.
- `zone_change_sets` stores the immutable request identity, expected/result generation and hashes, operations, before/after RRset hashes, retained result, actor metadata and no-op marker. Database triggers reject update and delete.
- A PostgreSQL zone-row lock serializes same-zone commits. The transaction re-derives and verifies the current record-table projection before applying a request.
- Canonical projection self-verification recomputes every stored RRset hash and the complete zone hash before a managed state is trusted.
- CNAME exclusivity/cardinality, apex-CNAME, SOA apex/cardinality and delegation-NS exclusivity checks run against the complete resulting snapshot.
- The API limits the body to 256 KiB, rejects unknown JSON fields and returns `201` for a real change, `200` for no-op/replay and sanitized `409` responses for stale state, changed idempotency reuse, disabled mutation or detected drift.
- After first real opt-in, Manager zone/record CRUD, workflow state persistence, direct/rollback/provider record helpers and ACME present/cleanup paths reject mutation for that zone. Dry-run planning remains non-mutating and available.
- Audit records use action, identity, generation, hash and count metadata; record values are not written to audit evidence.

## Expected-red findings and corrections

1. Two deterministic concurrent PostgreSQL transactions initially produced SQLSTATE `40001` for the loser rather than the required typed stale conflict. Retaining the explicit zone-row fence and using `READ COMMITTED` lets the waiter observe the winner's generation/hash and return the stable stale-state error.
2. Direct modification of stored `record_sets` JSON was initially accepted because only the record tables were compared. Managed projection self-verification now recomputes the canonical JSON and hashes before every read/write.
3. The populated 031-to-032 upgrade fixture initially called the new guarded record store before migration 032 existed. The corrected upgrade QA seeds the legacy schema directly, matching the supported migrate-before-new-binary startup sequence.
4. The initial OpenAPI result composed a closed base schema with extension fields. The response is now an explicit strict schema and strict route parity passes.
5. The first live QA assertion omitted one SQL parameter. The harness was corrected without weakening its concurrency, immutability or redaction assertions.
6. Canonical validator self-tests then failed because the exact route-count baseline still required 186 routes after the two new code/OpenAPI operations advanced parity to 188. The strict test and current canonical route-count statements now require 188/188; historical 186-route evidence remains unchanged.

## Developer, QA, regression and security evidence

The following passed against the implementation source:

```text
make fmt
make fmt-check
make test-manager
make test-agent
make lint
make build-manager
make contract-check-strict
make api-contract-smoke
make secret-scan
make lab-zone-change-set-qa
make frontend-quality-image
make frontend-quality-all
scripts/ci/verify-project-cleanup.sh hexdns_frontend_29178d90_t0395-29178d90-9678
git diff --check
```

## Current-source migration-boundary refresh

On 2026-07-18, `make lab-zone-change-set-qa` first exposed a stale assertion in
the populated legacy-upgrade fixture: the test expected migrations 034 through
039 even though the current ordered schema also includes 040
(`bff_account_rate_limits`) and 041 (`bff_oidc_identity_containment`). The
fixture now compares the complete ordered 034–041 sequence. The rerun passed
the populated legacy migration repair, one-winner/one-stale change-set
concurrency, provider-mutation fencing, exact success reconciliation and
idempotent replay, monotonic node-bound delivery fences, metadata precondition
rejection, append-only ledgers, redacted audit evidence, and exact zero-resource
cleanup. Manager unit tests and the complete security/static gates passed after
the correction.

```text
current_source=2fbb4b3
test_contract_correction=stale 034-039 expectation -> exact 034-041 sequence
zone_change_set_qa=pass
manager_unit=pass
security_static=pass
serving_state_claim=none
product=NO-GO / UNVERIFIED
```

The live zone-change-set harness used the exact approved ARM64 PostgreSQL image and passed:

- populated migration 031 to 032;
- deterministic generation-zero baseline;
- one winner and one stale response for concurrent same-zone writers;
- stale, no-op, exact replay and changed-key behavior;
- append-only command-ledger enforcement;
- audit-value redaction;
- stored JSON projection tamper detection;
- underlying record-table drift detection;
- legacy Manager-path fencing; and
- zero owned containers, volumes and networks after cleanup.

The exact-source frontend aggregate `t0395-29178d90-9678` passed all 32 migrations, client and SSR builds, lint over 181 files with zero errors and 16 warnings, artifact/browser secret scans and 142/142 discovered/expected/executed Playwright API/mock contracts with zero skipped, flaky or unexpected outcomes. The opaque BFF session and Keycloak browser-bearer-free cases remained green. The source fingerprint was `d17831867b0ed772e00fc772f536cafcfc6a24a454d7a2117e93d988ec03a0b8`; the Manager image was `sha256:a945cfc0a7bebbbc6ee9512c5c5964e259267c95542cea0d4cadcf86921d8b2f`; the quality image was `sha256:f9a242c5004bd416824ebc63f6ae65815f1ac9b09bac523b2a97dd90570c548f`; and the PostgreSQL image was `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`. Duration was 363 seconds. Retained mode-`0600` JSON `.hexdns-airgap-work/frontend-quality-evidence/t0395-29178d90-9678.json` has SHA-256 `0a44fa364da0a5f7db0a405c9c90025c1624847e8833cf65d348bafd9664698c`; built-in and independent cleanup found zero project resources.

The browser aggregate is regression evidence for the Manager/BFF/API/mock surface; it is not PowerDNS publication or DNS-client UAT. The PostgreSQL harness is bounded operational UAT for the Manager concurrency contract only. Recovery is not applicable to this non-serving slice; serving-state recovery remains open.

Final synchronization passed strict documentation for 38 canonical documents and 12 ADRs with zero warnings/errors, the 526-row tracker with 88 Done and zero Ready, 386/386 traceability mappings, 122/122 validator self-tests, strict 188/188 OpenAPI route parity, 13/13 version projections, 11/11 Compose renders, 18/18 API fixtures, secret scan, Dockerized formatting, shell syntax and diff hygiene. The existing 362 strict runtime-hardening findings remain open.

## Evidence markers

```text
source_sha=29178d900c7fed3fcc7dc155fa0d87f96e038568
review=accepted
dev=pass
qa=pass
regression=pass
security=pass
uat=pass: bounded Manager/PostgreSQL and browser control-plane journey; no publication claim
recovery=n/a: Manager desired-state-only slice; serving recovery remains open
product=NO-GO / UNVERIFIED
```

## Important files

- `services/manager-api/migrations/032_zone_change_sets.sql`
- `services/manager-api/internal/models/zone_change_set.go`
- `services/manager-api/internal/api/zone_change_set.go`
- `services/manager-api/internal/api/zone_change_set_test.go`
- `services/manager-api/internal/store/zone_change_set.go`
- `services/manager-api/internal/store/zone_change_set_postgres.go`
- `services/manager-api/internal/store/zone_change_set_postgres_integration_test.go`
- `scripts/dev/lab-zone-change-set-qa.sh`
- `services/manager-api/openapi/openapi.yaml`

Classification: `VERIFIED_CODE`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_POSTGRESQL`, `VERIFIED_RUNTIME`, `PARTIAL`, `UNVERIFIED_SERVING_RUNTIME`.

Product, release and GA remain **NO-GO / UNVERIFIED**.
