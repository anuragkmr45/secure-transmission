---
title: Desired-state digest binding evidence
scope: Manager and Agent desired-state envelope zone/RRset digest binding
date: 2026-07-25
classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# Desired-State Digest Binding

This change adds Manager-issued top-level `zoneDigests` and
`recordSetDigests` to the canonical signed desired-state envelope. The
Manager derives the arrays from the complete `zoneRecordSets` projection before
signing, persists them in the latest desired-state row and immutable delivery
JSON, and documents them as read-only OpenAPI metadata. The Agent rejects signed
RRset transport payloads when either top-level digest array is missing, extra,
count-mismatched, or inconsistent with the transported complete zone/RRset
projection. The Manager apply-result path also rejects otherwise valid
zone-writer ACK evidence when the immutable delivery has missing or mismatched
top-level zone/RRset digest metadata, preventing malformed signed envelope
metadata from being accepted as an applied state.

Reviewed source commit: `120e5f24bd0338f063c571f28735e0deb2754304`.

## Code Paths

- `services/manager-api/internal/models/node.go` and
  `services/agent/internal/enrollment/enrollment.go` define the transport
  types.
- `services/manager-api/internal/api/node.go` derives both top-level digest
  arrays from `zoneRecordSets` before canonical signing.
- `services/manager-api/internal/store/node_zone_record_sets.go`,
  `node_seed.go`, and `node_postgres.go` validate, normalize, clone, persist,
  and return digest bindings.
- `services/manager-api/migrations/087_node_desired_state_digest_bindings.sql`
  adds `node_desired_states.zone_digests` and `record_set_digests`, then
  backfills immutable delivery JSON from existing `zoneRecordSets`.
- `services/agent/cmd/hexdns-agent/main.go` fails closed on missing, extra, or
  mismatched top-level digest metadata for signed RRset transport.
- `services/manager-api/internal/store/node_config_apply.go` validates
  `zoneDigests` and `recordSetDigests` against immutable `zoneRecordSets`
  before accepting Agent zone-writer ACK evidence.
- `services/manager-api/openapi/openapi.yaml` advertises `zoneDigests` and
  `recordSetDigests` as Manager-issued read-only signed-envelope metadata.

## Focused Verification

- PASS:
  `docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./cmd/hexdns-agent -run 'TestVerifyDesiredStateZoneRecordSetDigestsRequireSignedTopLevelBindings|TestVerifyDesiredStateZoneDeliveryFencesRequireSignedExpiringPrimaryScope|TestVerifyDesiredStateZoneRecordSetsRequireFencePolicy' -count=1`
- PASS:
  `docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/api -run 'TestDesiredStateZoneDeliveryFencesAreManagedSignedExpiringAndMonotonic' -count=1`
- PASS:
  `docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/store -run 'TestSeedNodeDesiredStateRoundTripsCompleteZoneRecordSets|TestSeedNodeDesiredStateRejectsZoneRecordSetDigestMismatch' -count=1`
- PASS:
  `docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/migrate -run 'TestMigrationSequenceAndCertificateOverlapSchema' -count=1`
- PASS:
  temporary `postgres:16-alpine` integration with
  `HEXDNS_POSTGRES_INTEGRATION_URL=postgres://postgres:postgres@host.docker.internal:<ephemeral>/hexdns?sslmode=disable`
  and `go test ./internal/store -run 'TestPostgresZoneChangeSetContract' -count=1`.
- PASS:
  `docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/store -run TestSeedNodeConfigApplyResultMustMatchZoneRecordSetDelivery -count=1`

## Broad Verification

- PASS: `make test-agent`
- PASS: `make test-manager`
- PASS: `make contract-check-strict`
- PASS: `make fmt-check`
- PASS: `make secret-scan`
- PASS: `git diff --check`

## Remaining Limits

This is bounded source, contract, migration, and database integration evidence.
It does not prove production mTLS/reconnect, external signing-key custody or
rotation ceremony, production PowerDNS writer fencing, independent production
DNS observation, broad UAT, release eligibility, or GA.
