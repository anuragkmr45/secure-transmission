# Backup Verification Archive Material Guard Current Evidence

Source commit: `297475d1298702d833e9bf1406fe2a26de2e21be`

HexShield candidate manifest SHA-256 after repin: `5928e0acabd81d2359e7314e9ebc0d5b919e64c10e0864c3c673220764bf61cc`

## Behavior

Manager backup verification now requires retained archive material before filesystem checksum verification or backup state mutation. A backup must be succeeded or verified, unexpired, and have a nonblank retained storage path plus exact SHA-256 checksum metadata before `/api/v1/backups/{id}/verify` can run.

Rows with missing archive paths or malformed checksum metadata return `409 BACKUP_NOT_VERIFIABLE` before archive-path disclosure, filesystem checksum IO, `backup.verified` audit append, status mutation, or persisted verification warnings.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test ./internal/api -run '^TestBackupVerifyRejectsMissingArchiveMaterialBeforeMutation$' -count=1 -v` failed because verification returned `200`, persisted failed verification state, and exposed the sensitive archive path in verification warnings.
- Focused regression after implementation: Dockerized `go test ./internal/api -run '^TestBackupVerifyRejectsMissingArchiveMaterialBeforeMutation$' -count=1 -v` passed.
- Adjacent API subset: Dockerized `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`, active-index validation and `make secret-scan` passed.
- Expected pre-sync drift: `make docs-check` failed only on reviewed hashes for `services/manager-api/internal/api/backup.go`, `services/manager-api/internal/api/backup_test.go` and `services/manager-api/openapi/openapi.yaml`; `make contract-check-strict` failed only because the HexShield candidate still referenced the prior `hexdns_commit_sha`.

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup verification hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA remain open.
