# Restore Dry-Run-Only Create Guard Current Evidence

Date: 2026-07-29

Source commit: 3362978f0f054b84d2078a5a073ef5bd936af880

## Scope

This bounded HDNS-B0014/S005 hardening slice makes restore job creation fail
closed unless the retained restore job is explicitly marked `dryRun: true`.
SeedStore and PostgresStore both use the shared restore lifecycle validator, so
planned, running, and cancelled non-dry-run restore job rows are rejected before
state or audit mutation.

This is Manager store source-test evidence only. It does not claim
PostgreSQL/WAL PITR restore, destructive isolated restore execution, recovery
epoch assignment, post-restore Manager/PowerDNS reconciliation, stale-writer
rejection after restored database state, forward recovery generation, production
backup custody, clean-target HDNS-T0398, independent UAT, release, or GA.

## Expected-Red Regression

Command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestSeedRestoreJobCreateRejectsNonDryRunExecutionState' -count=1 -v
```

Result before implementation: failed as expected because planned, running, and
cancelled non-dry-run restore jobs were persisted instead of returning
`ErrConflict`.

## Verification

Focused regression after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestSeedRestoreJobCreateRejectsNonDryRunExecutionState' -count=1 -v
```

Result: passed.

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
5bd39c1b189319f3bda9bfb4d0c355e89a1e4db8dbae44b598310bf4ca7228f9  services/manager-api/internal/store/backup_seed.go
003eac5e933a873507221404cb7aa69dba5d6ed29fb0179565466030ed7549b0  services/manager-api/internal/store/backup_test.go
9dd535f582f202b3b4a4813e274b5a99ce6521ae5d3aaf60d50dfaabc5e05069  services/manager-api/internal/store/backup_postgres_integration_test.go
```

## Cleanup

Post-source cleanup audit is required after commit.

## Remaining Gates

HDNS-B0014 and HDNS-S005 remain In Progress pending PostgreSQL/WAL PITR restore,
destructive isolated restore target execution, recovery epoch assignment,
post-restore Manager/PowerDNS reconciliation, stale-writer rejection after
restored database state, forward recovery generation, production backup custody,
clean-target HDNS-T0398, external acceptance, independent UAT, release, and GA.
