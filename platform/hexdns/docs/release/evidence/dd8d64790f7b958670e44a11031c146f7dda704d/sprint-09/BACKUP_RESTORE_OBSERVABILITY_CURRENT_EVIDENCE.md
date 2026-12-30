# Backup Restore Observability Current Evidence

Commit under test: `2b8f3810af9a9e613415dfc183b7f3f16c38f0cc`.

Scope: M4 observability increment for backup/restore operations. This exposes backup freshness age and latest restore verification state in Manager ops status and Prometheus metrics. It is not PostgreSQL PITR, not destructive database restore, and not production alert-routing acceptance.

## Implemented Behavior

- `/api/v1/ops/status` now exposes:
  - `backups.backupAgeSeconds`
  - `backups.restoreVerificationStatus`
  - `backups.restoreVerificationTimestamp`
- Prometheus metrics now include:
  - `hexdns_backup_age_seconds`
  - `hexdns_restore_verification_status{status="..."}`
  - `hexdns_restore_verification_timestamp`
- Backup age is derived from the latest successful or verified backup job timestamp.
- Restore verification status is derived from the latest restore job:
  - `verified` only when the latest job is a successful rehearsal with archive checksum validation and every manifest artifact verified;
  - `failed` for failed restore jobs, including stale replay-safety blocks;
  - `pending` for planned/running jobs;
  - `cancelled` for cancelled jobs;
  - `incomplete` for succeeded non-rehearsal or incomplete artifact-verification results;
  - `not_verified` when no restore job is available.
- Existing restore-rehearsal freshness, stale replay-safety block, failed restore job, and backup-stale alerts remain in place.

## Verification

Passed:

- Dockerized focused Manager API ops tests:
  - `go test ./internal/api -run 'Test(RestoreRehearsalMetricsExposeLastSuccess|RestoreReplaySafetyBlockIsObservable|RestoreJobFailureAlertFollowsRestoreStatus)' -count=1 -v`
- Dockerized observability package tests:
  - `go test ./internal/observability -count=1 -v`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

The verified-state API regression creates a backup, runs a successful non-destructive restore rehearsal, and proves metrics plus `/api/v1/ops/status` expose backup age and `restoreVerificationStatus=verified`. The stale-replay regression creates a failed restore rehearsal and proves metrics plus ops status expose `restoreVerificationStatus=failed` alongside the existing replay-safety block signal. The Prometheus renderer regression proves the new metric names render and do not leak secret markers.

## Remaining Gaps

- No production metrics retention or alert-routing acceptance.
- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No destructive isolated restore target or controlled cutover.
- No recovery epoch assignment after destructive database restore.
- No post-restore Manager/PowerDNS reconciliation.
- No stale-writer rejection after a destructive restored database state.
- No actual forward recovery generation after restore.
- No measured production RTO/RPO.
- No independent production restore verification ceremony.
