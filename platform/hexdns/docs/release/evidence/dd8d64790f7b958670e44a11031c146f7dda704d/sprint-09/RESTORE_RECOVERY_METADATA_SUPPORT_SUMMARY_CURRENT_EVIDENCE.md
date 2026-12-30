# Restore Recovery Metadata Support Summary Evidence

Source commit: `e92937105c4a3462a2351b3e59ee3f3ea28ba94e`

## Scope

Manager support bundles now retain the restore recovery metadata block count in
the sanitized ops status projection.

`observability/ops-status.json` includes
`restoreRecoveryMetadataBlocked` beside the existing
`restoreReplaySafetyBlocked` count. The sanitized ops, diagnostics and active
alert projections also retain the stable `RestoreRecoveryMetadataBlocked` alert
name while continuing to drop raw alert labels, annotations, messages, warnings
and high-cardinality metric labels.

## Verification

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestSupportBundleOpsSummaryDropsRawAlertAndMetricLabels|TestRestoreRecoveryMetadataBlockIsObservable'`
- `make test-manager`
- `make fmt-check`
- `git diff --check`
- `make secret-scan`
- `make contract-check-strict`

`make docs-check` failed before this evidence sync only on reviewed-hash drift
for `services/manager-api/internal/api/backup.go` and
`services/manager-api/internal/api/backup_test.go`; the current evidence sync
records those updated hashes.

## Remaining

This is bounded HDNS-CODEX-M4 Manager support-bundle restore observability
hardening only. PostgreSQL/WAL PITR restore, destructive isolated restore target
execution, recovery epoch assignment, post-restore Manager/PowerDNS
reconciliation execution, stale-writer rejection after restored database state,
forward recovery generation, production backup custody, clean-target
HDNS-T0398, external acceptance, UAT, release and GA remain open.
