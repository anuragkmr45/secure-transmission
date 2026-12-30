# Restore Plan Dry-Run False Guard Current Evidence

Source commit: `bc840a8870b1495beb2026b9fdced393b51a2694`

Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Summary

`POST /api/v1/restores/plan` now rejects `dryRun:false` with `409 RESTORE_EXECUTION_NOT_AVAILABLE` instead of silently returning a dry-run-only restore plan.

The API remains a non-destructive planning lane:

- `dryRun:false` does not create a restore job.
- `dryRun:true` and omitted `dryRun` keep the existing dry-run planning behavior.
- `POST /api/v1/restores` remains the separate restore rehearsal endpoint and still rejects executable restore requests with its existing dry-run guard.

Because Manager OpenAPI is HexShield integration-candidate reviewed material, the candidate manifest was repinned to source commit `bc840a8870b1495beb2026b9fdced393b51a2694` with `generated_at=2026-07-27T09:05:00Z`.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/backup.go` | `3a5c3b37877b61c23bdaf579ad9b203b1deae41a08c1108a880baf9d4e70a282` |
| `services/manager-api/internal/api/backup_test.go` | `d51cc120cd6ba9bcebb4e21e8cd6ae60ebb87351dd85d6f80061f9fb945ed518` |
| `services/manager-api/openapi/openapi.yaml` | `905d35b50db01e399334c8f5399f276d568cc43f5d5e4e86f9bedb8187f6e45b` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |
| `scripts/quality/check_hexshield_contract_candidate.py` | `d9840f4a6977faaf694ed50f56519a9a19c700d8838b9af1a85386d70c861b44` |

## Verification

Passed before the source commit:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestRestorePlanRejectsDryRunFalse|TestBackupLifecycleCreatesVerifiesAndPlansRestore|TestRestoreCreateWhenEnabledRejectsDryRunFalse' -count=1 -v`
- `make test-manager`
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_openapi_routes.py`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

Passed after candidate manifest repin:

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py`

Full evidence-sync gates are recorded in `docs/planning/CODEX_EXECUTION_STATE.yaml`.

## Remaining Gates

This is a truth and contract guard for the restore planning endpoint only. The following remain open:

- PostgreSQL/WAL/PITR restore.
- Destructive restore execution.
- Isolated restore target and acceptance.
- Recovery epoch assignment.
- Post-restore Manager/PowerDNS reconciliation.
- Stale-writer rejection after restored database state.
- Production backup custody ceremony.
- Failover and DR acceptance.
- Clean-target `HDNS-T0398`.
- UAT, release, and GA.
