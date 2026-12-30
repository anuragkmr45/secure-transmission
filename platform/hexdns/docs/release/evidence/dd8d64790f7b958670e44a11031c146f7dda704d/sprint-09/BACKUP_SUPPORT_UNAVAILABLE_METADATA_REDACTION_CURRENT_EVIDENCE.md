# Backup And Support Unavailable Metadata Redaction Evidence

Source commit: `ba00ac58261d778e7f9eda88b32a5b2eaa214e79`

Scope: bounded HDNS-CODEX-M4 Manager backup/support API metadata hardening.

## Behavior

- `GET /api/v1/backups` and `GET /api/v1/backups/{id}` keep backup status, size, timing, encryption and verification metadata, but omit artifact paths, archive checksums, signatures and inline manifests when the retained backup artifact is not succeeded/verified and unexpired.
- `GET /api/v1/support-bundles` and `GET /api/v1/support-bundles/{id}` keep support bundle status, size, timing and sanitization metadata, but omit artifact paths, archive checksums and inline manifests when the retained support bundle artifact is not succeeded and unexpired.
- Store rows remain unchanged for internal restore, verification and audit logic; redaction is applied to API response copies.

## Verification

- Expected-red focused Dockerized Manager API regression failed before implementation because expired backup/support list and detail metadata returned `200` while disclosing retained manifest, path and checksum metadata.
- Focused Dockerized Manager API regression passed:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestBackupSupportMetadataReadsRedactExpiredArtifacts$' -count=1 -v`
- Adjacent Dockerized Manager API subset passed:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v`
- Manager subsystem gate passed:
  - `make test-manager`
- Source gates before evidence sync passed:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
- Pre-sync expected drift:
  - `make docs-check` failed only on reviewed hash drift for `backup.go`, `backup_test.go`, and `openapi.yaml`.
  - `make contract-check-strict` failed only on stale HexShield candidate material pin for `services/manager-api/openapi/openapi.yaml`.
- HexShield candidate pin refreshed to source commit `ba00ac58261d778e7f9eda88b32a5b2eaa214e79`.
- Refreshed candidate manifest SHA-256: `a0d7deb324c08048882bb5a2e6921feffc6a7a7d672a1ca43a0491d8c2d48768`.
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
