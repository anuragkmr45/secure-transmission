# Backup And Support Expired Artifact Read Guard Evidence

Source commit: `3dc1a45e18789ccf92d8950e1ab802e117bbefbe`

Scope: bounded HDNS-CODEX-M4 Manager backup/support API artifact-read hardening.

## Behavior

- `GET /api/v1/backups/{id}/manifest` rejects expired or otherwise non-readable backup artifacts with `409 BACKUP_ARTIFACT_UNAVAILABLE` before returning manifest data.
- `GET /api/v1/backups/{id}/download` rejects expired or otherwise non-readable backup artifacts with `409 BACKUP_ARTIFACT_UNAVAILABLE` before returning local Manager storage path or checksum metadata.
- `GET /api/v1/support-bundles/{id}/manifest` rejects expired or otherwise non-readable support-bundle artifacts with `409 SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE` before returning manifest data.
- `GET /api/v1/support-bundles/{id}/download` rejects expired or otherwise non-readable support-bundle artifacts with `409 SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE` before returning local Manager storage path or checksum metadata.

## Verification

- Expected-red focused Dockerized Manager API regression failed before implementation because expired backup/support manifest and download reads returned `200` and disclosed manifest, path, or checksum metadata.
- Focused Dockerized Manager API regression passed:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestBackupSupportArtifactReadsRejectExpiredArtifactsBeforeDisclosure$' -count=1 -v`
- Adjacent Dockerized Manager API subset passed:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v`
- Manager subsystem gate passed:
  - `make test-manager`
- Source gates before evidence sync passed:
  - `make fmt-check`
  - `git diff --check`
  - `make secret-scan`
- Pre-sync expected drift:
  - `make docs-check` failed only on reviewed hash drift for `backup.go`, `backup_test.go`, and `openapi.yaml`.
  - `make contract-check-strict` failed only on stale HexShield candidate material pin for `services/manager-api/openapi/openapi.yaml`.
- HexShield candidate pin refreshed to source commit `3dc1a45e18789ccf92d8950e1ab802e117bbefbe`.
- Refreshed candidate manifest SHA-256: `f83f47aca332b2b6a170778100070146c8bb49b498655e9280e0b29003200e9f`.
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
