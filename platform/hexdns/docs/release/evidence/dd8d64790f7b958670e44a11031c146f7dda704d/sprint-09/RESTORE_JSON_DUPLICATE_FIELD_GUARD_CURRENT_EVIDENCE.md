---
title: Restore JSON duplicate field guard evidence
status: current-worktree evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0014]
---

# Restore JSON Duplicate Field Guard Evidence

Source commit: `50990a116d736f10cfdef13d4c2696e77baee8d0`

## Summary

Backup and restore mutation request bodies now use bounded, required JSON
decoding with duplicate and case-variant object-field rejection.

This closes ambiguity where a request body could include duplicate control
fields such as `dryRun`/`DryRun` or `kind`/`Kind` and rely on the final decoded
value. The guarded endpoints are:

- `POST /api/v1/backups`
- `POST /api/v1/restores/plan`
- `POST /api/v1/restores`

The restore path still remains non-destructive and rehearsal-only. `dryRun=false`
continues to return `RESTORE_EXECUTION_NOT_AVAILABLE`; this change prevents
ambiguous JSON from reaching backup creation, restore planning, restore job
creation, or restore audit mutation.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/backup.go` | `bcc9aadfa212c08b9b6871e2c7131b6921e70923bf44c80b85a9707ab7811c1c` |
| `services/manager-api/internal/api/backup_test.go` | `13a5bdff86aa6e5b7fcc9d6b617f7f0db290cbcacc84c41ebba63454b8bb1f54` |

## Verification

- `docker run --rm -v "$PWD":/repo -w /repo/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackupRestoreMutationsRejectDuplicateJSONFieldsBeforeMutation|TestRestoreCreateWhenEnabledRejectsDryRunFalse|TestRestorePlanRejectsDryRunFalse' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

## Remaining Gates

This is bounded Manager API input-hardening evidence only. PostgreSQL/WAL/PITR
restore, destructive isolated restore target, recovery epoch assignment after
destructive restore, post-restore Manager/PowerDNS reconciliation, stale-writer
rejection after restored database state, production backup custody, clean-target
`HDNS-T0398`, UAT, release, and GA remain open. `HDNS-B0014` remains In
Progress.
