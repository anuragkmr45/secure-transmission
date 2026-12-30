---
title: Desired-state recovery and fencing binding
status: bounded-current-source-evidence
scope: Manager and Agent desired-state envelope recovery epoch and fencing token binding
owner_role: Security Engineer
related_tasks: [HDNS-B0013]
---

# Desired-state Recovery and Fencing Binding

## Scope

This change adds top-level Manager-issued desired-state `recoveryEpochs` and
`fencingTokens` metadata to the canonical signed desired-state envelope. Each
entry is derived from the allocated zone delivery fence and repeats the zone
identity, zone generation, and either the Manager-owned recovery epoch or the
writer fencing token. The Agent fails closed when a fenced signed desired-state
payload is missing either top-level binding, carries either binding without
fences, or has metadata that does not exactly match the corresponding signed
fence.

It does not prove live production key custody, HSM/KMS integration, key
rotation rollout, revocation distribution, CA rollover, multi-replica trust
continuity, independent UAT, or production release readiness.

## Implementation

- `services/manager-api/internal/models/node.go`, `services/manager-api/internal/store/store.go`,
  and `services/agent/internal/enrollment/enrollment.go` add top-level
  `recoveryEpochs` and `fencingTokens` to the desired-state transport model.
- `services/manager-api/internal/api/node.go` derives both top-level arrays
  from allocated zone delivery fences before canonical signing.
- Seed and PostgreSQL storage normalize direct store callers with fences but no
  top-level recovery/fencing arrays, validate exact fence-to-envelope
  agreement, persist the latest top-level envelope values, and materialize
  them in immutable delivery JSON.
- Migration `086_node_desired_state_recovery_fencing.sql` adds the PostgreSQL
  `node_desired_states.recovery_epochs` and `node_desired_states.fencing_tokens`
  columns and backfills retained delivery JSON from existing
  `zoneDeliveryFences`.
- `services/agent/cmd/hexdns-agent/main.go` rejects signed fenced desired
  state when top-level `recoveryEpochs` or `fencingTokens` are missing, extra,
  or inconsistent with zone delivery fences.
- `services/manager-api/openapi/openapi.yaml` documents both fields as
  Manager-issued read-only signed-envelope metadata.

## Verification

```text
docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./cmd/hexdns-agent -run 'TestVerifyDesiredStateZoneDeliveryFencesRequireSignedExpiringPrimaryScope' -count=1
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/api -run 'TestDesiredStateZoneDeliveryFencesAreManagedSignedExpiringAndMonotonic' -count=1
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/store -run 'TestSeedNodeDesiredStateRoundTripsCompleteZoneRecordSets' -count=1
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/migrate -run 'TestMigrationSequenceAndCertificateOverlapSchema' -count=1
docker run --rm -e HEXDNS_POSTGRES_INTEGRATION_URL="postgres://postgres:postgres@host.docker.internal:<ephemeral-port>/hexdns?sslmode=disable" -e HEXDNS_MIGRATIONS_DIR=/app/migrations -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/store -run 'TestPostgresZoneChangeSetContract' -count=1
make test-agent
make test-manager
make contract-check-strict
make fmt-check
make secret-scan
git diff --check
make docs-check
make tracker-check
```

All listed checks passed for the current worktree. The temporary PostgreSQL
integration used a fresh `postgres:16-alpine` container and applied all
Manager migrations through `086_node_desired_state_recovery_fencing.sql`
before proving the mutable `recovery_epochs` and `fencing_tokens` columns and
immutable delivery JSON agree.

## Remaining Gaps

`HDNS-B0013` remains **In Progress**. This is bounded source and test evidence
only. Live production mTLS/reconnect proof, signing-key custody and rotation
drills, revocation distribution, CA rollover, workload-certificate lifecycle,
multi-replica continuity, independent QA/UAT, production proof, release, and
GA remain open.
