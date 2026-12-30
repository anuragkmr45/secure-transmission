# Restore Result Timestamp Canonicalization Current Evidence

Date: 2026-07-29

Source commit: `49b94593bf07c6f962e3a8588b8f2c4f0af3c731`

## Scope

This bounded HDNS-B0014/S005 hardening slice makes restore job persistence canonicalize retained `result.completedAt` against the restore job lifecycle timestamp. Seed and Postgres create/update paths now store terminal restore result timestamps that match the retained job `completedAt`, and scrub `result.completedAt` for non-terminal restore jobs.

This is Manager store/API source-test evidence only. It does not claim PostgreSQL/WAL PITR restore, destructive isolated restore execution, recovery epoch assignment, post-restore Manager/PowerDNS reconciliation, stale-writer rejection after restored database state, forward recovery generation, production backup custody, clean-target HDNS-T0398, independent UAT, release, or GA.

## Expected-Red Regression

Command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestSeedRestoreJobCanonicalizesResultCompletedAt -count=1 -v
```

Result before implementation: failed as expected because restore creation preserved a stale `result.completedAt` that did not match the retained restore job `completedAt`.

## Verification

Focused regression after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'Test(Seed|Postgres)RestoreJob(RejectsMismatchedResultStatusMutation|CanonicalizesResultCompletedAt)' -count=1 -v
```

Result: passed. The Postgres integration regressions compiled and skipped because `HEXDNS_POSTGRES_INTEGRATION_URL` was not set.

Adjacent source tests:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(BackupVerifyRejectsExpiredSucceededBackupBeforeMutation|RestorePlanAndCreateRejectExpiredSucceededBackup|BackupCreateVerifyAndRestoreDisabledByDefault|RestoreCreateWhenEnabledRunsArchiveRehearsal|RestoreCancelRejectsTerminalJobBeforeMutation)' -count=1 -v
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
c37c86682263196f1b85cb4aa0bc76299970bf9ae26047e2c9b3dedc7a4a22be  services/manager-api/internal/store/backup_seed.go
2c5ad297e19f3eff994f25b90d54281e296ccded902c209c0566c0f3e2d5dfdf  services/manager-api/internal/store/backup_postgres.go
bdb500e686ed7fd3481cfc8f6dc0eefcd788289b5805ecb109b0fbf87b56ca89  services/manager-api/internal/store/backup_test.go
7cd16d34ec99da486bacb5080e2ecb803bfd40f025828758d9dab156887f6656  services/manager-api/internal/store/backup_postgres_integration_test.go
```

## Cleanup

Post-source cleanup audit found no generated repo temp directories and no project-scoped HexDNS/HexShield/lab/Manager/PowerDNS/PostgreSQL containers, volumes, or networks.

## Remaining Gates

HDNS-B0014 and HDNS-S005 remain In Progress pending PostgreSQL/WAL PITR restore, destructive isolated restore target execution, recovery epoch assignment, post-restore Manager/PowerDNS reconciliation, stale-writer rejection after restored database state, forward recovery generation, production backup custody, clean-target HDNS-T0398, external acceptance, independent UAT, release, and GA.
