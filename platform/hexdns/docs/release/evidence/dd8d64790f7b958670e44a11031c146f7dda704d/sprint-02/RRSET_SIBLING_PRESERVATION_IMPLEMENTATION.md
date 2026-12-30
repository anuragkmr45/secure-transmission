---
title: HexDNS Sprint 02 RRset sibling-preservation and canonical-hash implementation
status: bounded-candidate
scope: HDNS-B0010 partial correction at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-15
supersedes: []
related_requirements: [BRD-MAT-003, PRD-MAT-003, FRD-MAT-003, NFR-MAT-003, TRD-MAT-003, GA-MAT-003]
related_adrs: [ADR-0022]
---

# Sprint 02 RRset sibling-preservation and canonical-hash implementation

## Outcome

The current-worktree candidate corrects the bounded sibling-overwrite defect in Manager's compatibility provider path. Manager now groups active scalar record-value projections into one deterministic complete RRset per canonical owner/type before whole-zone create/update and direct record-set upsert. A single-value delete computes the intended after-state: it sends `REPLACE` with remaining siblings, or `DELETE` only when no value remains.

Governed workflow execute and rollback use the same after-state builder. Earlier successful items in one workflow are projected into later items, so two same-RRset mutations cannot overwrite each other, and the projection is filtered by zone. Owner/type moves fail closed with `dns.ErrNotImplemented` because safely changing both the old and new RRsets requires the still-missing zone change-set transaction.

The candidate now also supplies the first versioned ADR-0022 canonicalization foundation. `hexdns-dns-v1` normalizes every currently supported record type, canonicalizes owner/type/TTL/value sets, removes duplicates, sorts deterministically, and produces stable SHA-256 RRset and desired-zone hashes from compact field-delimited JSON. Stable golden vectors cover RRset and zone hashes, equivalent IPv6 and target-name representations, every supported record type, record/RRset ordering, duplicate values, explicit empty delete targets, unescaped UTF-8 JSON content and invalid-state rejection.

This is not completion of ADR-0022 or HDNS-B0010. Hashes are not persisted or exposed by an API and the Agent/observer do not consume the vector yet. The schema and API still have no zone generation, expected generation/hash, `409` stale-generation contract, deployment ledger, outbox, fenced Agent writer, PowerDNS read-back or independent DNS observation. The task therefore remains `In Progress`.

## Baseline reproduction

An immutable source archive from `dd8d64790f7b958670e44a11031c146f7dda704d` was extracted under `/tmp`; the repository worktree and Git metadata were not changed. A minimal external regression selected the first `api A` value from seed zone `z2`, called baseline `providerRecordSet`, and required both siblings.

Command:

```text
env DOCKER_CONFIG=/tmp/hexdns-docker-public docker run --rm -v /tmp/hexdns-b0010-baseline-dd8d647:/baseline -w /baseline/services/manager-api golang:1.22-alpine go test ./internal/api -run TestBaselineProviderRecordSetPreservesSiblings -count=1
```

Expected result: non-zero. Baseline returned only `10.30.10.21`; the sibling `10.30.10.22` was absent. The temporary test is not a repository deliverable; its SHA-256 was `5be35f09a7ca1b9ced73d32b87a21f273a93ef3704b97aacd9204851ccdcd4d5`.

This reproduces the production risk because PowerDNS translates `UpsertRecordSet` into a whole-RRset `REPLACE`, and the mock provider has the same replacement semantics.

The final canonical-vector test file was also copied into a separate immutable archive of the same baseline and run without changing repository bytes:

```text
docker run --rm --pull=never -v /tmp/hexdns-b0010-canonical-baseline-dd8d647/services/manager-api:/src -w /src golang:1.22-alpine go test ./internal/dns -run TestCanonical -count=1
```

Expected result: non-zero. The baseline did not define `CanonicalizeRecordSet`, `CanonicalRecordValue`, `CanonicalRecordSetHash`, or `CanonicalZoneHash`. The external test copy SHA-256 was `835f02c6457a59d742f0f15efb98da0c7eed324289ca12938527d1f261df6c62`.

## Current implementation

- `providerRecordSets` canonicalizes owner/type identity, groups complete unique values, sorts RRsets and values deterministically, omits disabled records and rejects inconsistent sibling TTLs without logging record content.
- `providerZone` and `providerRecordSet` now use that grouped projection instead of one provider RRset per scalar value.
- `providerRecordSetAfterMutation` computes a complete target after-state for add/edit/remove, preserves sibling TTL semantics, rejects cross-zone contamination and rejects owner/type moves until zone change sets exist.
- `projectDesiredRecordMutations` overlays prior workflow items so later same-RRset operations include earlier successful intended state.
- Direct apply, governed execution and rollback call the shared mutation path. Existing RBAC, idempotency, workflow approval and disabled-by-default feature flags remain authoritative and unchanged.
- `CanonicalizeRecordSet` validates owner/type/TTL/value state, normalizes A, AAAA, target-name, TXT, MX, SRV, CAA and SOA representations, deduplicates values and returns stable order.
- `CanonicalRecordSetHash` hashes a versioned compact JSON document containing canonical owner, type, TTL and complete values. `CanonicalZoneHash` sorts unique non-empty RRsets and hashes canonical zone identity plus each RRset identity, TTL and digest.
- Empty value sets are accepted only for a standalone explicit delete-target hash. A complete zone snapshot rejects empty or duplicate RRset identities, invalid types, invalid values, invalid owner names and non-positive TTLs.
- The adjacent actor-contract correction makes user `roles`, `scopes` and effective `permissions` serialize as arrays rather than `null`; it was required by the pre-existing full Manager regression and changes no authorization decision.

## Verification

Focused current-worktree command:

```text
env DOCKER_CONFIG=/tmp/hexdns-docker-public docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(ProviderRecordSetsAreCanonicalDeterministicAndFailClosed|ProjectedRRSetMutationNeverIncludesAnotherZone|ProviderZoneGroupsCompleteRRSetSiblings|ApplyDNSActionPreservesCompleteRRSetSiblings|DeleteDNSActionPreservesRemainingRRSetSiblings|WorkflowRecordAddPreservesCompleteRRSetSiblings|MultiItemWorkflowProjectsEarlierRRSetSiblingMutations|WorkflowRecordDeletePreservesRemainingRRSetSiblings)$' -count=1
```

Result: pass, eight focused tests.

Focused canonical-hash command:

```text
docker run --rm --pull=never -v /Users/anuragkumar/Desktop/hexdns/services/manager-api:/src -w /src golang:1.22-alpine go test ./internal/dns -run TestCanonical -count=1
```

Result: pass for six top-level tests and thirteen named normalization/failure subtests. The stable RRset vector is `38f7b8858a2d70cf1af987686d4ad5d97065a4275f522b2dd1559b9b3f08f721`; the stable zone vector is `2ac17717423aea6efc5ca76d8b77eef63b2d47fe831eed5dbe747959d17db114`.

Broader commands:

```text
make test-manager
make fmt-check
make lint
git diff --check
```

Results at the reviewed worktree:

- `make test-manager`: pass for every Manager package.
- `make fmt-check`: pass for Manager and Agent Go source.
- `make lint`: pass for Manager and Agent `go vet`.
- `git diff --check`: pass for the scoped Go change before documentation synchronization; final repository-wide result is recorded after synchronization.

The first broad Manager run exposed an unrelated current-worktree actor-contract failure (`scopes` was a nil slice). `actorFromUser` was corrected to return canonical empty arrays, after which the exact full Manager target passed. This is recorded rather than hidden as an initial failure.

## Security and failure review

- Direct provider mutation remains protected by `dns:apply`, required idempotency and `HEXDNS_ALLOW_DIRECT_DNS_APPLY`; its binary default remains false.
- Workflow execution still requires its existing authoritative RBAC, request state, approval/quorum checks, idempotency and execution feature flag.
- Projection is zone-scoped. A focused expected-red test first proved that a prior mutation from another zone could contaminate an RRset; the one-line zone filter then made the test and full suite pass.
- Inconsistent sibling TTLs fail closed. The error identifies only the owner/type key and does not expose record values.
- Owner/type movement fails before a provider call. No attempt is made to emulate atomic two-RRset change with sequential writes.
- Canonicalization rejects malformed state before hashing. SHA-256 is content identity only, not a signature, MAC, secret-encryption mechanism or serving proof; no authenticity claim is made.
- Compact UTF-8 JSON uses fixed struct field order, no trailing newline and disabled HTML escaping. The version string is part of every hash preimage, so a representation change must introduce a new version instead of silently changing existing hashes.
- DNS TXT content can contain challenge material. The implementation hashes it in memory and the tests/errors do not log values; no raw content or digest is persisted by this slice.
- The canonicalizer is not connected to generation allocation or provider mutation. This intentionally avoids claiming stale-write safety before the desired-state/outbox transaction exists.
- No secret, credential, certificate, Agent desired state, database migration or production DNS state was changed.

## Synchronization

Final canonical static gates after the hash foundation pass: documentation `38` plus `12` ADRs, tracker `526` rows with `77` Done and zero Ready, traceability `386/386`, validators `116/116`, fixed routes `179/179`, version projections `13/13`, Compose renders `11/11`, secret scan and diff hygiene. The `362` strict runtime-hardening findings remain open. The reviewed incremental worktree fingerprint is `456ba153da6655b95c155146310372a3e39a3a77300d181ce1c397c936cba800`.

The first documentation run rejected the new Sprint 02 evidence because its exact path was absent from the material-review allowlist. The validator was extended only for this evidence file, its reviewed hash was synchronized, and the final strict documentation run passed. The initial failure is not represented as a pass.

## Evidence

- `services/manager-api/internal/api/server.go:2146-2176`
- `services/manager-api/internal/api/server.go:2311-2490`
- `services/manager-api/internal/api/server.go:2563-2808`
- `services/manager-api/internal/api/server.go:1948-1958`
- `services/manager-api/internal/api/rrset_preservation_test.go:16-278`
- `services/manager-api/internal/dns/canonical.go`
- `services/manager-api/internal/dns/canonical_test.go`
- `services/manager-api/internal/dns/powerdns.go:155-168`
- `services/manager-api/internal/dns/powerdns.go:566-583`
- `services/manager-api/internal/dns/mock.go:129-173`
- `services/manager-api/internal/store/postgres.go:1013-1057`
- `services/manager-api/internal/store/postgres.go:1558-1567`

Source hashes at verification:

- `services/manager-api/internal/api/server.go`: `5890fb485d2d1d3858b1b4144e57457f80df60d50e31bb57a8e52ac5763736aa`
- `services/manager-api/internal/api/rrset_preservation_test.go`: `734f365bf7ed521dd943507ea5e9f4dce2ce9e593c8b75c224157c47204c1992`
- `services/manager-api/internal/dns/canonical.go`: `f510ab92bbed689bfe9448dd9d1544cc6ea0763a705468042a4d730f9eef4e00`
- `services/manager-api/internal/dns/canonical_test.go`: `835f02c6457a59d742f0f15efb98da0c7eed324289ca12938527d1f261df6c62`

Classification: `VERIFIED_CODE`, `VERIFIED_TEST`, `PARTIAL`, `UNVERIFIED_RUNTIME`.

No live PostgreSQL/PowerDNS black-box QA, cross-component Agent/observer vector, persisted desired hash, stale-generation rejection, migration, forward-recovery, UAT, production, release or GA pass is claimed. Product, release and GA remain **NO-GO / UNVERIFIED**.
