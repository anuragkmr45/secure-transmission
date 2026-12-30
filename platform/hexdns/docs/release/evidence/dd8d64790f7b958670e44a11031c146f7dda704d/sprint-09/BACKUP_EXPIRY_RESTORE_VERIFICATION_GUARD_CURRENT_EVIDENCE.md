---
title: Backup expiry restore and verification guard evidence
status: current-worktree evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0014]
---

# Backup Expiry Restore And Verification Guard Evidence

Scope: M4 backup/restore maturity increment for retention-bound restore target
truth. This prevents backup metadata whose retention expiry has passed from
remaining usable for verification or restore just because the stored status has
not yet been transitioned to `expired`.

## Current Behavior

- `POST /api/v1/backups/{id}/verify` now requires both a verifiable status
  (`succeeded` or `verified`) and an unexpired `expiresAt` timestamp.
- `POST /api/v1/restores/plan` now requires both a restorable status
  (`succeeded` or `verified`) and an unexpired `expiresAt` timestamp.
- `POST /api/v1/restores` applies the same expiry guard before restore job
  creation or archive rehearsal.
- Missing, malformed, equal-to-now, or past `expiresAt` values fail closed as
  expired for these public API gates.
- Verification denials are audited as `backup.verify_denied` with
  `BACKUP_NOT_VERIFIABLE`; restore creation denials are audited as
  `restore.denied` with `BACKUP_NOT_RESTORABLE`.
- Denial responses do not expose archive storage paths or checksums.
- Manager OpenAPI documents the unexpired precondition for backup verification,
  restore planning, and restore creation.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/backup.go` | `cd1a7ca6395ba23f1dd2376838e45d12a0fb5f1697795bf901d2e564dc0f49fe` |
| `services/manager-api/internal/api/backup_test.go` | `72f2387711677aa17db4237df1b3d31c6adf5a670954596e89569128e912692f` |
| `services/manager-api/openapi/openapi.yaml` | `a35a7609ee34e4d20e352cc5c5c2467f2443692b31b406197d5a9bd414b31850` |

## Verification

Passed:

- Focused Dockerized public API expiry regressions:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackupVerifyRejectsExpiredSucceededBackupBeforeMutation|TestRestorePlanAndCreateRejectExpiredSucceededBackup' -count=1 -v`
- Dockerized Manager backup/restore/support API subset:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackup|TestRestore|TestSupportBundle' -count=1`
- Full Manager regression:
  - `make test-manager`
- Active execution index regeneration:
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py`
- Formatting, tracker, docs, secret, diff, and active-index gates:
  - `make fmt-check`
  - `python3 scripts/quality/validate_tracker.py`
  - `make docs-check`
  - `make secret-scan`
  - `git diff --check`
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`

## Remaining Limits

- PostgreSQL integration execution still depends on `HEXDNS_POSTGRES_INTEGRATION_URL`.
- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated destructive restore target or controlled production cutover.
- No Manager collection of Agent local journal bytes.
- No recovery epoch assignment after destructive database restore.
- No post-restore Manager/PowerDNS/independent authoritative reconciliation execution.
- No stale-writer rejection proven after a destructive restored database state.
- No actual forward recovery generation after restore.
- No measured production RTO/RPO or production DR drill.

HDNS-B0014 remains In Progress.
