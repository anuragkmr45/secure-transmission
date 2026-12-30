# Backup And Support Download Metadata Guard Evidence

Source commit: `9317e7ea13ac1754fcaa400d6e3fdba28f57102e`

Scope: bounded HDNS-CODEX-M4 Manager backup/support API contract hardening.

## Behavior

- `GET /api/v1/backups/{id}/download` returns typed archive download metadata instead of a loose placeholder map.
- `GET /api/v1/support-bundles/{id}/download` returns the same metadata contract with `artifactType: support-bundle`.
- The current local Manager archive path/checksum contract is preserved.
- Both endpoints explicitly report `streamingImplemented: false`, `streamingAvailable: false`, and a non-empty `streamingUnavailableReason` so API clients do not infer byte streaming from the route name.

## Verification

- Expected-red focused Dockerized Manager API regression failed before implementation because backup/support download metadata lacked `artifactType` and `streamingUnavailableReason`.
- Focused Dockerized Manager API regression passed:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestBackupRestoreSupportDownloadMetadataReportsStreamingUnavailable$' -count=1 -v`
- Adjacent Dockerized Manager API subset passed:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v`
- Manager subsystem gate passed:
  - `make test-manager`
- Source gates before evidence sync passed:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make tracker-check`
  - `make secret-scan`
- Pre-sync expected drift:
  - `make docs-check` failed only on reviewed hash drift for `backup.go`, `backup_test.go`, `models/backup.go`, and `openapi.yaml`.
  - `make contract-check-strict` failed only on stale HexShield candidate material pin for `services/manager-api/openapi/openapi.yaml`.
- HexShield candidate pin refreshed to source commit `9317e7ea13ac1754fcaa400d6e3fdba28f57102e`.
- Refreshed candidate manifest SHA-256: `a24a9a7e7fec7f5188a591e75294f9df29b1b27cdc5b0726f76cdf394b518e3d`.
- Post-sync standard gates passed:
  - `make docs-check`
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
  - `make tracker-check`

## Non-Claims

This does not implement archive byte streaming. This does not prove PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, production infrastructure behavior, clean-target HDNS-T0398, external acceptance, UAT, release, or GA readiness.
