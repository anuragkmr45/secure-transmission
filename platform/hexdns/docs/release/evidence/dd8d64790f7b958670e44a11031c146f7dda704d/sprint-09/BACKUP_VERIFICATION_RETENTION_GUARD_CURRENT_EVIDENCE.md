# Backup Verification Retention Guard Current Evidence

Scope: M4 backup/restore maturity increment for non-destructive restore
rehearsal and backup custody. This hardens backup verification so retained
backup metadata cannot be promoted to `verified` after its retention window has
expired. It is not PostgreSQL WAL/PITR restore, not destructive database
replacement, and not production DR certification.

Source commit: `c3c6a38a74808815749aac9f51ca2611e862253a`

## Current Behavior

- `SeedStore.UpdateBackupVerification` now rejects verification updates unless
  the retained backup status is verifiable and `expiresAt` is present, parseable,
  and still in the future.
- `PostgresStore.UpdateBackupVerification` applies the same guard before
  mutation and repeats it in the SQL update predicate with
  `expires_at IS NOT NULL AND expires_at > now()`, so a backup expiring between
  read and update fails closed.
- Denied verification of an expired-but-`succeeded` backup returns
  `store.ErrConflict`, preserves the retained backup status and verification
  field, and does not append a success audit event.
- The public API already rejected expired backups before verification or restore
  planning; this change moves the retention boundary into the store mutation
  path as well.

## Expected-Red Reproduction

Before implementation, the focused seed-store regression failed because an
expired `succeeded` backup could be marked `verified` directly through the
store:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestSeedBackupVerificationRejectsExpiredSucceededMutation -count=1 -v
```

Observed pre-fix failure:

```text
UpdateBackupVerification expired succeeded error = <nil>, want ErrConflict
```

## Verification

Passed after the fix:

- Focused Dockerized store retention regressions:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'Test(SeedBackupVerificationRejects(NonVerifiableStatusMutation|ExpiredSucceededMutation)|PostgresBackupVerificationRejectsExpiredSucceededMutation)' -count=1 -v`
  - `TestPostgresBackupVerificationRejectsExpiredSucceededMutation` compiled
    and skipped because `HEXDNS_POSTGRES_INTEGRATION_URL` was not set.
- Full Dockerized Manager store package:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -count=1 -v`
- Dockerized Manager backup/restore API subset:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(BackupVerifyRejectsExpiredSucceededBackupBeforeMutation|RestorePlanAndCreateRejectExpiredSucceededBackup|BackupCreateVerifyAndRestoreDisabledByDefault|RestoreCreateWhenEnabledRunsArchiveRehearsal)' -count=1 -v`
- Full Manager regression:
  - `make test-manager`
- Source gates before evidence sync:
  - `make fmt-check`
  - `make secret-scan`
  - `git diff --check`
  - `python3 scripts/quality/validate_tracker.py`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make contract-check-strict`

## Reviewed Source

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/store/backup_seed.go` | `0cc039b5ddb2a2362bf49d0f126e0086f7d6dd6ddc0952e56981744f5b31a067` |
| `services/manager-api/internal/store/backup_postgres.go` | `a86f79e223fa8f3bc2a0156ba528ca5ae34efdad3ceb4af58d6050616d0b102a` |
| `services/manager-api/internal/store/backup_test.go` | `20da4c0b68a3d46c0689ca5e9c14301d3bc8d0898133fd53f25ab5f359c38925` |
| `services/manager-api/internal/store/backup_postgres_integration_test.go` | `8137507ee7f6bf504ac5b0c81a15a38095452ab1c04307ca011dec5d6d993536` |

## Cleanup

Post-gate cleanup audit found no generated repo temp directories and no
project-scoped HexDNS, HexShield, lab, Manager, PowerDNS, or PostgreSQL
containers, volumes, or networks.

## Remaining Limits

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated destructive restore target or controlled production cutover.
- No recovery epoch assignment after destructive database restore.
- No post-restore Manager/PowerDNS/independent authoritative reconciliation
  execution.
- No stale-writer rejection proven after a destructive restored database state.
- No actual forward recovery generation after restore.
- No production backup-custody ceremony or independent restore acceptance.
- Clean-target `HDNS-T0398`, external acceptance, UAT, release, and GA remain
  open.

HDNS-B0014 and HDNS-S005 remain In Progress.
