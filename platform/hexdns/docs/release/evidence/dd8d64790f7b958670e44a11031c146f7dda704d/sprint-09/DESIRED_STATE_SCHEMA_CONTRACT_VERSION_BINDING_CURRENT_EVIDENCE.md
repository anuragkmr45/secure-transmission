---
title: Desired-state schema and contract version binding
status: bounded-current-source-evidence
scope: Manager and Agent desired-state envelope schema/contract binding
owner_role: Security Engineer
related_tasks: [HDNS-B0013]
---

# Desired-state Schema and Contract Version Binding

## Scope

This change binds the Manager-issued desired-state envelope `schemaVersion` and
Agent `contractVersion` into the canonical signed desired-state payload. The
Agent fails closed when either top-level version is missing or unsupported
before accepting a signed fenced desired state.

It does not prove live production key custody, HSM/KMS integration, key
rotation rollout, revocation distribution, CA rollover, multi-replica trust
continuity, independent UAT, or production release readiness.

## Implementation

- `services/manager-api/internal/models/node.go` defines the current
  desired-state schema and contract version identifiers.
- `services/manager-api/internal/api/node.go` writes those identifiers into
  every newly issued desired state before canonical signing.
- `services/manager-api/internal/store/store.go`, seed storage, PostgreSQL
  storage, immutable delivery materialization, and migration
  `082_node_desired_state_envelope_versions.sql` persist and return the
  top-level version fields.
- `services/agent/internal/enrollment/enrollment.go` decodes the same fields.
- `services/agent/cmd/hexdns-agent/main.go` rejects signed desired state when
  `schemaVersion` or `contractVersion` is absent or unsupported.
- `services/manager-api/openapi/openapi.yaml` documents both properties as
  Manager-issued read-only signed-envelope metadata.

## Verification

```text
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/api -run 'Test(DesiredStateGenerationIsMonotonicPerNodeAndSignatureBound|SignedDesiredStateApplyResultRequiresVerifiedSignatureStatus|DesiredStateZoneDeliveryFencesAreManagedSignedExpiringAndMonotonic)' -count=1
docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./cmd/hexdns-agent -run 'TestVerifyDesiredStateZoneDeliveryFencesRequireSignedExpiringPrimaryScope' -count=1
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/migrate -run 'TestMigrationSequenceAndCertificateOverlapSchema' -count=1
docker run --rm -e HEXDNS_POSTGRES_INTEGRATION_URL="postgres://postgres:postgres@host.docker.internal:<ephemeral-port>/hexdns?sslmode=disable" -e HEXDNS_MIGRATIONS_DIR=/app/migrations -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/store -run 'TestPostgresZoneChangeSetContract' -count=1
make test-manager
make test-agent
make contract-check-strict
make fmt-check
make secret-scan
git diff --check
```

All listed checks passed for the current worktree. Focused coverage verifies
issued and claimed Manager envelopes expose the expected versions, proves
tampering either version invalidates signature verification, and proves the
Agent rejects missing or unsupported version metadata. The PostgreSQL
integration check used a temporary `postgres:16-alpine` container and applied
all Manager migrations through `082_node_desired_state_envelope_versions.sql`
before exercising `SetNodeDesiredState`/`GetNodeDesiredState`.

## Remaining Gaps

`HDNS-B0013` remains **In Progress**. This is bounded source and test evidence
only. Live production mTLS/reconnect proof, signing-key custody and rotation
drills, revocation distribution, CA rollover, workload-certificate lifecycle,
multi-replica continuity, independent QA/UAT, production proof, release, and
GA remain open.
