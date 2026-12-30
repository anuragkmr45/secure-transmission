---
title: Desired-state environment binding
status: bounded-current-source-evidence
scope: Manager and Agent desired-state envelope environment binding
owner_role: Security Engineer
related_tasks: [HDNS-B0013]
---

# Desired-state Environment Binding

## Scope

This change binds the Manager-issued desired-state `environment` into the
canonical signed desired-state payload. The Agent fails closed when the signed
payload is missing an environment or does not match the Agent's local
`expectedEnvironment`.

It does not prove live production key custody, HSM/KMS integration, key
rotation rollout, revocation distribution, CA rollover, multi-replica trust
continuity, independent UAT, or production release readiness.

## Implementation

- `services/manager-api/internal/models/node.go` defines supported
  desired-state environments: `lab`, `staging`, and `production`.
- `services/manager-api/internal/config/config.go`,
  `services/manager-api/cmd/hexdns-manager/main.go`, and
  `services/manager-api/internal/api/server.go` wire the Manager runtime
  `HEXDNS_DESIRED_STATE_ENVIRONMENT` value, defaulting to `lab`.
- `services/manager-api/internal/api/node.go` writes the environment into each
  desired state before canonical signing.
- `services/manager-api/internal/store/store.go`, seed storage, PostgreSQL
  storage, immutable delivery materialization, and migration
  `083_node_desired_state_environment.sql` persist and return the environment.
- `services/agent/internal/config/config.go` adds local Agent
  `expectedEnvironment`, configurable through
  `HEXDNS_AGENT_EXPECTED_ENVIRONMENT` and defaulting to `lab`.
- `services/agent/internal/enrollment/enrollment.go` decodes `environment`.
- `services/agent/cmd/hexdns-agent/main.go` rejects signed desired state when
  `environment` is absent or differs from the local expected environment.
- `services/manager-api/openapi/openapi.yaml` documents `environment` as
  Manager-issued read-only signed-envelope metadata.

## Verification

```text
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/api -run 'Test(DesiredStateGenerationIsMonotonicPerNodeAndSignatureBound|SignedDesiredStateApplyResultRequiresVerifiedSignatureStatus|DesiredStateZoneDeliveryFencesAreManagedSignedExpiringAndMonotonic|ACMEDNS01AgentDesiredStateCompilesCurrentManagedZoneRecordSets|ACMEDNS01ManagedZoneAgentPublicationIsFenced)' -count=1
docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./cmd/hexdns-agent -run 'TestVerifyDesiredStateZoneDeliveryFencesRequireSignedExpiringPrimaryScope' -count=1
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/config -run 'Test(DesiredStateEnvironmentMustBeExactSupportedValue|AgentDeliverySecurityBooleansRequireExactLowercaseValues|RequiredAgentZoneDeliveryFencesNeedSignedExpiringState)' -count=1
docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./internal/config -run 'Test(DefaultPollingConfigurationIsBounded|LoadValidatesExpectedEnvironment|LoadRejectsWhitespaceMutatedModeEnvironment)' -count=1
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/migrate -run 'TestMigrationSequenceAndCertificateOverlapSchema' -count=1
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

All listed checks passed for the current worktree. Focused coverage verifies
issued and claimed Manager envelopes expose the expected environment, proves
tampering the environment invalidates signature verification, proves the Agent
rejects missing or mismatched environment metadata, and validates exact
Manager/Agent environment config parsing. The PostgreSQL integration check
used a temporary `postgres:16-alpine` container and applied all Manager
migrations through `083_node_desired_state_environment.sql` before exercising
`SetNodeDesiredState`/delivery materialization environment round-trip.

## Remaining Gaps

`HDNS-B0013` remains **In Progress**. This is bounded source and test evidence
only. Live production mTLS/reconnect proof, signing-key custody and rotation
drills, revocation distribution, CA rollover, workload-certificate lifecycle,
multi-replica continuity, independent QA/UAT, production proof, release, and
GA remain open.
