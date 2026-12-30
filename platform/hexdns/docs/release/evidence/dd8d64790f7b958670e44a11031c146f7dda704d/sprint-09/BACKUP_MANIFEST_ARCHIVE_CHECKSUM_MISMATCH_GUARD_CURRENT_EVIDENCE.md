# Backup Manifest Archive Checksum Mismatch Guard Current Evidence

Source commit: `f52971c2c6a0916a9760b1a7d87657f3a680f880`

HexShield candidate manifest SHA-256 after repin: `6fdc23e853bdddc77c57ea641e4ffc94c31290c7774932b9057dd65b9066f69d`

## Behavior

Manager backup verification, restore planning, and restore creation now require retained backup job archive checksum metadata and retained manifest archive checksum metadata to be mutually consistent when the manifest checksum is present and syntactically valid. A succeeded or verified, unexpired backup with valid archive path/checksum metadata and retained manifest material is still not verifiable or restorable when the retained manifest points at a different archive checksum than the backup job.

Such mismatched backups return `409 BACKUP_NOT_VERIFIABLE` from `/api/v1/backups/{id}/verify` before filesystem checksum IO, `backup.verified` audit append, status mutation, persisted verification data, or archive-path disclosure. Restore planning and creation return `409 BACKUP_NOT_RESTORABLE` before manifest validation, restore-job creation, rehearsal IO, or archive-path disclosure; restore creation records `restore.denied` and creates no restore job.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test ./internal/api -run '^TestBackupVerifyAndRestoreRejectManifestArchiveChecksumMismatchBeforeMutation$' -count=1 -v` failed because verification returned `200`, set status `verified`, disclosed retained archive and manifest metadata, and reported `manifestValid=true` despite a mismatched manifest `archiveChecksumSha256`.
- Focused regression after implementation: Dockerized `go test ./internal/api -run '^TestBackupVerifyAndRestoreRejectManifestArchiveChecksumMismatchBeforeMutation$' -count=1 -v` passed.
- Adjacent API subset: Dockerized `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`, active-index validation and `make secret-scan` passed.
- Expected pre-sync drift: `make docs-check` failed only on reviewed hashes for `services/manager-api/internal/api/backup.go`, `services/manager-api/internal/api/backup_test.go` and `services/manager-api/openapi/openapi.yaml`; `make contract-check-strict` failed only because the HexShield candidate still referenced the prior `hexdns_commit_sha`.

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/restore metadata hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA remain open.
