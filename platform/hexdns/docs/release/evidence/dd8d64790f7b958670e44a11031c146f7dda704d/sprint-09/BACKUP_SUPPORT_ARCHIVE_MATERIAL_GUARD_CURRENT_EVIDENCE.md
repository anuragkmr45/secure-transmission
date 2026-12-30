# Backup/Support Archive Material Guard Current Evidence

Source commit: `e604c6e5cbd8f10bea9bb5bbef92a102c417c551`

HexShield candidate manifest SHA-256 after repin: `f51df3afa01776f8fc70f4d953ae54019e510a35d989335a887b1d50a506896e`

## Behavior

Manager backup and support-bundle artifact reads now require retained archive material before returning manifest or download metadata. Backup reads require a succeeded or verified, unexpired backup plus a nonblank retained storage path and valid SHA-256 checksum. Support-bundle reads require a succeeded, unexpired bundle plus the same retained archive metadata.

Rows with missing archive paths or malformed checksums return `409 BACKUP_ARTIFACT_UNAVAILABLE` or `409 SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE` before manifest, local path, checksum or support redaction-policy disclosure. List/detail metadata uses the same availability predicate and redacts artifact fields when archive material is incomplete.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportArtifactReadsRejectMissingArchiveMaterial$' -count=1 -v` failed because manifest/download reads returned `200` with missing path or malformed checksum metadata.
- Focused regression after implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportArtifactReadsRejectMissingArchiveMaterial$' -count=1 -v` passed.
- Adjacent API subset: Dockerized `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`, active-index validation and `make secret-scan` passed.
- Expected pre-sync drift: `make docs-check` failed only on reviewed hashes for `services/manager-api/internal/api/backup.go`, `services/manager-api/internal/api/backup_test.go` and `services/manager-api/openapi/openapi.yaml`; `make contract-check-strict` failed only because the HexShield candidate still referenced the prior `hexdns_commit_sha`.

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA remain open.
