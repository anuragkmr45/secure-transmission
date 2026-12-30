# Restore Running StartedAt Lifecycle Guard Current Evidence

Date: 2026-07-29

Source commit: 0de9a87fb3c44c05c2269bc0f0dabb7729b53239

## Scope

This bounded HDNS-B0014/S005 hardening slice makes restore job running
lifecycle timestamps explicit before state or audit mutation. Dry-run restore
jobs created directly in `running` status must provide a parseable `startedAt`,
and planned-to-running updates assign a canonical store timestamp when the
retained planned row does not already have one.

SeedStore and PostgresStore now share the running-startedAt rule. The
Postgres update path stores the computed `started_at` value in the same
compare-and-set update that advances retained status and canonical result JSON.

This is Manager store source-test evidence only. It does not claim
PostgreSQL/WAL PITR restore, destructive isolated restore execution, recovery
epoch assignment, post-restore Manager/PowerDNS reconciliation, stale-writer
rejection after restored database state, forward recovery generation, production
backup custody, clean-target HDNS-T0398, independent UAT, release, or GA.

## Expected-Red Regression

Command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/store/backup_test.go services/manager-api/internal/store/backup_postgres_integration_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestSeedRestoreJob(CreateRejectsRunningWithoutStartedAt|UpdateAssignsRunningStartedAt)' -count=1 -v
```

Result before implementation: failed as expected because direct running restore
creation without `startedAt` was accepted and a planned-to-running update
returned a retained running row with empty `StartedAt`.

## Verification

Focused regression after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/store/backup_seed.go services/manager-api/internal/store/backup_postgres.go services/manager-api/internal/store/backup_test.go services/manager-api/internal/store/backup_postgres_integration_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'Test(SeedRestoreJobCreateRejectsRunningWithoutStartedAt|SeedRestoreJobUpdateAssignsRunningStartedAt|PostgresRestoreJobCreateRejectsRunningWithoutStartedAt|PostgresRestoreJobUpdateAssignsRunningStartedAt)' -count=1 -v
```

Result: passed. The Postgres integration regressions compiled and skipped
because `HEXDNS_POSTGRES_INTEGRATION_URL` was not set.

Adjacent source tests:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'Test(SeedRestoreJob|PostgresRestoreJob)' -count=1 -v
make test-manager
```

Result: passed. The Postgres integration regressions compiled and skipped
because `HEXDNS_POSTGRES_INTEGRATION_URL` was not set.

Source gates before evidence sync:

```sh
make fmt-check
make docs-check
make tracker-check
make secret-scan
git diff --check
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
```

Result: passed.

## Reviewed Source Hashes

```text
2225ed9549c9b7ab138ad85f9e7c55b3c60a39f90995054a622ab1826a9dc381  services/manager-api/internal/store/backup_seed.go
3b774b1b78027a1181820807df7777147f7d6ce9f1d6961f548d6b5677a400e8  services/manager-api/internal/store/backup_postgres.go
2d2f11d8cde493fbf3ea44cc133f6db1fb1532bd8e17df9481914e2afbc654e0  services/manager-api/internal/store/backup_test.go
fc3ded82a1fcb20038809a1f22017fb0235298d7fa8b2cc9bee401adbf2a407d  services/manager-api/internal/store/backup_postgres_integration_test.go
```

## Cleanup

Post-source cleanup audit is required after commit.

## Remaining Gates

HDNS-B0014 and HDNS-S005 remain In Progress pending PostgreSQL/WAL PITR restore,
destructive isolated restore target execution, recovery epoch assignment,
post-restore Manager/PowerDNS reconciliation, stale-writer rejection after
restored database state, forward recovery generation, production backup custody,
clean-target HDNS-T0398, external acceptance, independent UAT, release, and GA.
