---
title: Desired-state not-before binding
status: bounded-current-source-evidence
scope: Manager and Agent desired-state envelope not-before binding
owner_role: Security Engineer
related_tasks: [HDNS-B0013]
---

# Desired-state Not-before Binding

## Scope

This change adds a top-level Manager-issued desired-state `notBefore` validity
start to the canonical signed desired-state envelope. The Agent fails closed
when a signed desired-state payload is missing `notBefore`, when it does not
match `issuedAt`, or when zone delivery fences do not match the envelope
validity window.

It does not prove live production key custody, HSM/KMS integration, key
rotation rollout, revocation distribution, CA rollover, multi-replica trust
continuity, independent UAT, or production release readiness.

## Implementation

- `services/manager-api/internal/models/node.go`, `services/manager-api/internal/store/store.go`,
  and `services/agent/internal/enrollment/enrollment.go` add top-level
  `notBefore` to the desired-state transport model.
- `services/manager-api/internal/api/node.go` stamps `notBefore` equal to
  `issuedAt` before canonical signing.
- Seed and PostgreSQL storage normalize empty `notBefore` to `issuedAt` for
  direct store callers, persist it through the latest desired-state projection,
  and materialize it in immutable delivery JSON.
- Migration `084_node_desired_state_not_before.sql` adds the PostgreSQL
  `node_desired_states.not_before` column and backfills retained delivery JSON
  from canonical `issuedAt` strings where possible.
- `services/agent/cmd/hexdns-agent/main.go` rejects signed desired state when
  `notBefore` is missing, malformed, mismatched with `issuedAt`, not yet valid,
  or inconsistent with zone-delivery fence validity.
- `services/manager-api/openapi/openapi.yaml` documents `notBefore` as
  Manager-issued read-only signed-envelope metadata.

## Verification

```text
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/api -run 'Test(DesiredStateGenerationIsMonotonicPerNodeAndSignatureBound|SignedDesiredStateApplyResultRequiresVerifiedSignatureStatus)' -count=1
docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./cmd/hexdns-agent -run 'TestVerifyDesiredStateZoneDeliveryFencesRequireSignedExpiringPrimaryScope' -count=1
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/migrate -run 'TestMigrationSequenceAndCertificateOverlapSchema' -count=1
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/store -run 'TestSeedNodeDesiredStateRoundTripsCompleteZoneRecordSets' -count=1
docker run --rm -e HEXDNS_POSTGRES_INTEGRATION_URL="postgres://postgres:postgres@host.docker.internal:<ephemeral-port>/hexdns?sslmode=disable" -e HEXDNS_MIGRATIONS_DIR=/app/migrations -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/store -run 'TestPostgresZoneChangeSetContract' -count=1
make test-manager
make test-agent
make contract-check-strict
make docs-check
make tracker-check
make fmt-check
make secret-scan
git diff --check
```

All listed checks passed for the current worktree. The temporary PostgreSQL
integration used a fresh `postgres:16-alpine` container and applied all
Manager migrations through `084_node_desired_state_not_before.sql` before
proving the mutable `not_before` column and immutable delivery JSON agree.

## Remaining Gaps

`HDNS-B0013` remains **In Progress**. This is bounded source and test evidence
only. Live production mTLS/reconnect proof, signing-key custody and rotation
drills, revocation distribution, CA rollover, workload-certificate lifecycle,
multi-replica continuity, independent QA/UAT, production proof, release, and
GA remain open.
