# Restore Recovery Metadata Observability Evidence

Source commit: `a3f8ec57406194ac3be609c6a45ff5a0309c08bb`

## Scope

Manager ops surfaces now expose restore recovery metadata preflight blocks as
operator-visible evidence.

Restore jobs whose `RestoreResult.recoveryMetadataPreflight.status` is
`blocked` increment `hexdns_restore_recovery_metadata_blocked_total`, appear in
`/api/v1/ops/status` under `backups.restoreRecoveryMetadataBlocked`, and raise
the `RestoreRecoveryMetadataBlocked` warning alert. Support-summary alert-name
allow-listing preserves this alert as a stable support-bundle signal.

Restore verification status is also stricter: a succeeded restore job is only
reported as `verified` when recovery metadata preflight proof is present,
passed, and confirms required metadata presence. Legacy or incomplete retained
succeeded jobs without the recovery metadata proof report `incomplete` instead
of verified.

## Verification

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/observability -run 'TestRestoreRecoveryMetadataBlockIsObservable|TestRestoreReplaySafetyBlockIsObservable|TestRestoreRehearsalMetricsExposeLastSuccess|TestRenderPrometheusContainsExpectedMetricsAndNoSecrets'`
- `make test-manager`
- `make fmt-check`
- `git diff --check`
- `make secret-scan`
- `make contract-check-strict`

`make docs-check` failed before this evidence sync only on reviewed-hash drift
for the five touched Manager source/test files; the current evidence sync
records those updated hashes.

## Remaining

This is bounded HDNS-CODEX-M4 Manager restore observability hardening only.
PostgreSQL/WAL PITR restore, destructive isolated restore target execution,
recovery epoch assignment, post-restore Manager/PowerDNS reconciliation
execution, stale-writer rejection after restored database state, forward
recovery generation, production backup custody, clean-target HDNS-T0398,
external acceptance, UAT, release and GA remain open.
