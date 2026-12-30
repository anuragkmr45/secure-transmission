# Restore Terminal Update Timestamp Order Guard Current Evidence

Date: 2026-07-29

Source commit: 7ee81b0b2d3fa8d824dbc9c7abaf6629d7adb4ec

## Scope

This bounded HDNS-B0014/S005 hardening slice makes restore job terminal update
paths reject retained dry-run restore rows whose execution lifecycle timestamps
would be rewound by a terminal `succeeded` or `failed` update. This covers
legacy running rows with missing, malformed, or future `startedAt` values before
the update path can generate a terminal `completedAt`.

SeedStore and PostgresStore now share a terminal execution lifecycle check
before state or audit mutation. Planned cancellation remains allowed without a
start timestamp; the stricter timestamp-order guard applies only to terminal
execution outcomes, `succeeded` and `failed`.

This is Manager store source-test evidence only. It does not claim
PostgreSQL/WAL PITR restore, destructive isolated restore execution, recovery
epoch assignment, post-restore Manager/PowerDNS reconciliation, stale-writer
rejection after restored database state, forward recovery generation, production
backup custody, clean-target HDNS-T0398, independent UAT, release, or GA.

## Expected-Red Regression

Command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/store/backup_test.go services/manager-api/internal/store/backup_postgres_integration_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestSeedRestoreJobUpdateRejectsTerminalTimestampRewind' -count=1 -v
```

Result before implementation: failed as expected because a retained legacy
running dry-run restore job with future `startedAt` updated to `succeeded`
instead of returning `ErrConflict`.

## Verification

Focused regression after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/store/backup_seed.go services/manager-api/internal/store/backup_postgres.go services/manager-api/internal/store/backup_test.go services/manager-api/internal/store/backup_postgres_integration_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'Test(SeedRestoreJobUpdateRejectsTerminalTimestampRewind|PostgresRestoreJobUpdateRejectsTerminalTimestampRewind|SeedRestoreJobCanonicalizesResultCompletedAt|PostgresRestoreJobCanonicalizesResultCompletedAt)' -count=1 -v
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
0940b91459742a740ff8dfbad2dff323cf9d2be9fd34d8224bdf9dcc48f5326f  services/manager-api/internal/store/backup_seed.go
a23282173073e403172ad5427f802cdcc632437c2b302974080d03d902c6edc9  services/manager-api/internal/store/backup_postgres.go
2d1339fd31ca4a372607fa8a004f5aa7a9a1c054506cf6c88719aee29ede3f90  services/manager-api/internal/store/backup_test.go
215a3b665cf67d6eee8e9cd72451b1cc334458d6b7c022ac3d0de51b7c141735  services/manager-api/internal/store/backup_postgres_integration_test.go
```

## Cleanup

Post-source cleanup audit is required after commit.

## Remaining Gates

HDNS-B0014 and HDNS-S005 remain In Progress pending PostgreSQL/WAL PITR restore,
destructive isolated restore target execution, recovery epoch assignment,
post-restore Manager/PowerDNS reconciliation, stale-writer rejection after
restored database state, forward recovery generation, production backup custody,
clean-target HDNS-T0398, external acceptance, independent UAT, release, and GA.
