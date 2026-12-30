---
title: Restore blocked metadata plan guard evidence
status: current-worktree evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0014]
---

# Restore Blocked Metadata Plan Guard Evidence

Source commit: `382f108c88e2c4d90902b9244ace10d95a3cf3be`

## Summary

Restore creation now refuses to create a rehearsal job when the restore plan is
already blocked by missing replay-safety or recovery metadata artifacts.

This closes a gap where a legacy or incomplete backup could produce a blocked
restore plan but still proceed into archive rehearsal and create a restore job.
The guarded path is:

- `POST /api/v1/restores`

The guard only covers the metadata gates that prove a backup can be evaluated
for replay safety and recovery custody. Destructive restore execution remains
unimplemented and unavailable.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/backup.go` | `13653534742f61f4dbc5262a12084012c99db7107cb1997d783d481858bcbb8c` |
| `services/manager-api/internal/api/backup_test.go` | `ea56af6c399783aad3b265f8d9fe5f84941327b639e837b7c56c2fac79b246c6` |

## Verification

- `docker run --rm -v "$PWD":/repo -w /repo/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestRestoreCreateRejectsBlockedRecoveryMetadataPlanBeforeRehearsal|TestRestoreCreateWhenEnabledRunsArchiveRehearsal|TestRestoreCreateWhenEnabledRejectsDryRunFalse|TestRestorePlanRejectsDryRunFalse|TestBackupRestoreMutationsRejectDuplicateJSONFieldsBeforeMutation' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

## Remaining Gates

This is bounded Manager API fail-closed restore rehearsal evidence only.
PostgreSQL/WAL/PITR restore, destructive isolated restore target, recovery epoch
assignment after destructive restore, post-restore Manager/PowerDNS
reconciliation, stale-writer rejection after restored database state, production
backup custody, clean-target `HDNS-T0398`, UAT, release, and GA remain open.
`HDNS-B0014` remains In Progress.
