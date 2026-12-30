# Restore Rehearsal Observability Current Evidence

Commit under test: current worktree after `d3ecf8ea`.

Scope: M4 observability increment for the existing non-destructive restore rehearsal lane. This is not PostgreSQL PITR, not database replacement, and not production DR certification.

## Implemented Behavior

- Manager Prometheus output includes `hexdns_restore_rehearsal_last_success_timestamp`.
- `/api/v1/ops/status` exposes `backups.restoreRehearsalLastSuccessTimestamp`.
- The timestamp advances only from succeeded restore jobs whose result has `rehearsal=true`.
- Failed, disabled, or non-rehearsal restore jobs do not establish restore freshness.
- Active alerts include `RestoreRehearsalStale` only when restore creation is enabled and no successful rehearsal exists in the last 7 days.
- Active alerts include `RestoreJobFailures` when restore job metrics contain failed jobs.
- The default restore-disabled posture does not raise the restore rehearsal freshness alert.

## Verification

Passed:

- Dockerized focused Go tests:
  - `go test ./internal/observability ./internal/api -run "Test(RenderPrometheusContainsExpectedMetricsAndNoSecrets|RestoreRehearsalMetricsExposeLastSuccess|RestoreCreateWhenEnabledRunsArchiveRehearsal|BackupCreateVerifyAndRestoreDisabledByDefault)" -count=1`
  - `go test ./internal/api -run "TestRestoreRehearsal(MetricsExposeLastSuccess|StaleAlertRequiresEnabledRestore)" -count=1`
  - `go test ./internal/api -run "TestRestore(RehearsalStaleAlertRequiresEnabledRestore|JobFailureAlertFollowsRestoreStatus)" -count=1`
- `git diff --check`

The focused API test creates a backup, runs an explicitly enabled restore rehearsal, verifies the Prometheus metric is present and non-zero, and verifies the protected ops status response reports a positive `restoreRehearsalLastSuccessTimestamp`.

The focused alert test verifies the stale-rehearsal warning is absent while restore creation is disabled, present when restore creation is enabled with no successful rehearsal, and cleared by a recent successful rehearsal timestamp.

The focused failure-alert test verifies a failed restore job status raises `RestoreJobFailures` and a succeeded restore job status does not.

## Remaining Gaps

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated restore target or controlled cutover.
- No recovery epoch assignment after database restore.
- No stale-generation or stale-writer rejection after restored database state.
- No post-restore Manager/PowerDNS reconciliation.
- No production metrics retention or Alertmanager proof.
