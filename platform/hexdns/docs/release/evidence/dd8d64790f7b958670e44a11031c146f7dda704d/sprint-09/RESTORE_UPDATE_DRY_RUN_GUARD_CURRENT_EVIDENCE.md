# Restore Update Dry-Run Guard Current Evidence

Date: 2026-07-29

Source commit: 9efe56aa48f938ca7eaf52ba385dece5bab3a1da

## Scope

This bounded HDNS-B0014/S005 hardening slice makes restore job updates fail
closed when the retained restore job is not a dry-run rehearsal. This covers
legacy or externally retained non-dry-run rows that predate the current create
guard.

SeedStore returns `ErrConflict` before state or audit mutation. PostgresStore
checks the retained `dry_run` value before mutation and also binds `dry_run =
true` in the SQL update predicate.

This is Manager store source-test evidence only. It does not claim
PostgreSQL/WAL PITR restore, destructive isolated restore execution, recovery
epoch assignment, post-restore Manager/PowerDNS reconciliation, stale-writer
rejection after restored database state, forward recovery generation, production
backup custody, clean-target HDNS-T0398, independent UAT, release, or GA.

## Expected-Red Regression

Command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestSeedRestoreJobUpdateRejectsRetainedNonDryRunJob' -count=1 -v
```

Result before implementation: failed as expected because a retained legacy
planned non-dry-run restore job was updated to cancelled instead of returning
`ErrConflict`.

## Verification

Focused regression after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'Test(SeedRestoreJobUpdateRejectsRetainedNonDryRunJob|PostgresRestoreJobUpdateRejectsRetainedNonDryRunJob)' -count=1 -v
```

Result: passed. The Postgres integration regression compiled and skipped because
`HEXDNS_POSTGRES_INTEGRATION_URL` was not set.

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
934ed17020b8aa7830748034f06b4b3a7de3f6bb61ef7e3692894ca77973b27e  services/manager-api/internal/store/backup_seed.go
ccd5804cfd4d4dc73063735f43dc3945fd495c59af74d5a2769bd45ac9c72384  services/manager-api/internal/store/backup_postgres.go
f0c7fa4ea822ff5099bc0fa3c626d91acf84b90590aed9aae62792287c387356  services/manager-api/internal/store/backup_test.go
01d5f106b9ff5b4a546e54cf064358e684ba0512f9581a95232154625bed1d4c  services/manager-api/internal/store/backup_postgres_integration_test.go
```

## Cleanup

Post-source cleanup audit is required after commit.

## Remaining Gates

HDNS-B0014 and HDNS-S005 remain In Progress pending PostgreSQL/WAL PITR restore,
destructive isolated restore target execution, recovery epoch assignment,
post-restore Manager/PowerDNS reconciliation, stale-writer rejection after
restored database state, forward recovery generation, production backup custody,
clean-target HDNS-T0398, external acceptance, independent UAT, release, and GA.
