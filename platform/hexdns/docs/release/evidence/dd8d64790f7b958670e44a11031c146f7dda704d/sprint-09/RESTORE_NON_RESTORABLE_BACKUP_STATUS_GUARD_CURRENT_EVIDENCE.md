---
title: Restore non-restorable backup status guard evidence
status: current-worktree evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0014]
---

# Restore Non-Restorable Backup Status Guard Evidence

Source commit: `cfd02e9ca3d00592c82d91afe110d980ebd8582d`

## Summary

Restore planning and restore creation now reject backup jobs whose status is not
`succeeded` or `verified`.

This closes a gap where a backup with a failed, pending, running, or expired job
status could still be used as the target of restore planning or restore
creation if it had manifest metadata. The guarded paths are:

- `POST /api/v1/restores/plan`
- `POST /api/v1/restores`

Restore creation records a denied audit event and refuses the request before
restore job creation or archive rehearsal. Restore planning remains
non-mutating and does not append audit events.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/backup.go` | `cd49df107e736d918d9e4eacd34d765cff7b13a9c203e79c4c42ba09d4e27ca9` |
| `services/manager-api/internal/api/backup_test.go` | `740def2a05cb8714e9b3cde4fda1eb4e7e8a6572d83bd9ec5829a18371d670c7` |

## Verification

- `docker run --rm -v "$PWD":/repo -w /repo/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestRestorePlanAndCreateRejectNonRestorableBackupStatus|TestRestoreCreateRejectsBlockedRecoveryMetadataPlanBeforeRehearsal|TestRestoreCreateWhenEnabledRunsArchiveRehearsal|TestRestoreCreateWhenEnabledRejectsDryRunFalse|TestRestorePlanRejectsDryRunFalse' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

## Remaining Gates

This is bounded Manager API fail-closed restore target-status evidence only.
PostgreSQL/WAL/PITR restore, destructive isolated restore target, recovery epoch
assignment after destructive restore, post-restore Manager/PowerDNS
reconciliation, stale-writer rejection after restored database state, production
backup custody, clean-target `HDNS-T0398`, UAT, release, and GA remain open.
`HDNS-B0014` remains In Progress.
