# Restore Replay-Safety Observability Current Evidence

Commit under test: `95bbcaf51e7393189c6f693afd62d70163b05169`.

Scope: M4 backup/restore observability increment. This records operator-visible evidence for stale-backup replay-safety blocks in the existing non-destructive restore rehearsal path. It is not PostgreSQL PITR, not database replacement, and not production disaster-recovery certification.

## Implemented Behavior

- Restore rehearsal still performs no destructive database replacement.
- When a dry-run restore job records `replaySafetyPreflight.staleRestoreBlocked=true`, the Manager ops snapshot increments a dedicated replay-safety block counter instead of relying only on generic failed restore counts.
- `/metrics` now exposes `hexdns_restore_replay_safety_blocked_total`.
- `/api/v1/ops/status` now exposes `backups.restoreReplaySafetyBlocked`.
- Active ops alerts now include `RestoreReplaySafetyBlocked` when at least one restore rehearsal has blocked stale backup replay-safety metadata.
- Existing restore rehearsal freshness and generic failed-restore job alerts remain intact.

## Verification

Passed:

- Dockerized focused Go tests:
  - `go test ./internal/api ./internal/observability -run 'TestRestoreReplaySafetyBlockIsObservable|TestRestoreRehearsalMetricsExposeLastSuccess|TestRestoreJobFailureAlertFollowsRestoreStatus|TestRenderPrometheusContainsExpectedMetricsAndNoSecrets' -count=1 -v`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

The focused stale replay observability regression creates a fenced desired-state backup, advances the Manager desired-state generation after that backup, performs a restore rehearsal, and verifies a failed dry-run restore job with `staleRestoreBlocked=true`. It then verifies Prometheus output includes `hexdns_restore_replay_safety_blocked_total 1`, ops status includes `restoreReplaySafetyBlocked=1`, and active alerts include `RestoreReplaySafetyBlocked`.

## Remaining Gaps

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated restore target or controlled cutover.
- No recovery epoch assignment after database restore.
- No destructive database replacement.
- No stale-writer rejection after a destructive restored database state.
- No post-restore Manager/PowerDNS reconciliation.
- No measured RTO/RPO.
- No production metrics retention, alert routing, or operator acknowledgement evidence.
