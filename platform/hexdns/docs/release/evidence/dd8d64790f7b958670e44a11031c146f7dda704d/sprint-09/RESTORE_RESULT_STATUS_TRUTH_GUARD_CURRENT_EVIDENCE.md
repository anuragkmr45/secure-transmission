# Restore Result Status Truth Guard Current Evidence

Date: 2026-07-29

Source commit: `12e49ac4c94cc43f50a2368894c54818f70f1a08`

## Scope

This bounded HDNS-B0014/S005 hardening slice makes restore job persistence reject contradictory lifecycle evidence before retained state or audit mutation. Direct seed and Postgres store callers can no longer create or update a restore job with a lifecycle `status` that disagrees with `result.status`.

This is Manager store/API source-test evidence only. It does not claim PostgreSQL/WAL PITR restore, destructive isolated restore execution, recovery epoch assignment, post-restore Manager/PowerDNS reconciliation, stale-writer rejection after restored database state, forward recovery generation, production backup custody, clean-target HDNS-T0398, independent UAT, release, or GA.

## Expected-Red Regression

Command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestSeedRestoreJobRejectsMismatchedResultStatusMutation -count=1 -v
```

Result before implementation: failed as expected because `CreateRestoreJob` accepted a `succeeded` restore job whose retained `result.status` was `failed`.

## Verification

Focused regression after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'Test(Seed|Postgres)RestoreJobRejectsMismatchedResultStatusMutation' -count=1 -v
```

Result: passed. The Postgres integration regression compiled and skipped because `HEXDNS_POSTGRES_INTEGRATION_URL` was not set.

Adjacent source tests:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(BackupVerifyRejectsExpiredSucceededBackupBeforeMutation|RestorePlanAndCreateRejectExpiredSucceededBackup|BackupCreateVerifyAndRestoreDisabledByDefault|RestoreCreateWhenEnabledRunsArchiveRehearsal|RestoreCancelRejectsTerminalJobBeforeMutation|RestoreCreateRejectsQueryBeforeMutation)' -count=1 -v
make test-manager
```

Result: passed.

Source gates before evidence sync:

```sh
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
```

Result: passed.

## Reviewed Source Hashes

```text
e27b81a708da6ed2ab0d3f9f308645dca9eb0e2dd0f5c57d3aff76108fb16610  services/manager-api/internal/store/backup_seed.go
fb5e6efdb3bebe75474e42226e56ab4e9a0c671fcfb3d1e5df814bad73cd102e  services/manager-api/internal/store/backup_postgres.go
6fbe744030c8bd389904922df079a078e9a4cc5dca29e3951c23b936e3c8fd6c  services/manager-api/internal/store/backup_test.go
04d82fb9b0b755f294dcfdee31e63da7348076e259c3d6f5682cf2395cdbf564  services/manager-api/internal/store/backup_postgres_integration_test.go
```

## Cleanup

Post-source cleanup audit found no generated repo temp directories and no project-scoped HexDNS/HexShield/lab/Manager/PowerDNS/PostgreSQL containers, volumes, or networks.

## Remaining Gates

HDNS-B0014 and HDNS-S005 remain In Progress pending PostgreSQL/WAL PITR restore, destructive isolated restore target execution, recovery epoch assignment, post-restore Manager/PowerDNS reconciliation, stale-writer rejection after restored database state, forward recovery generation, production backup custody, clean-target HDNS-T0398, external acceptance, independent UAT, release, and GA.
