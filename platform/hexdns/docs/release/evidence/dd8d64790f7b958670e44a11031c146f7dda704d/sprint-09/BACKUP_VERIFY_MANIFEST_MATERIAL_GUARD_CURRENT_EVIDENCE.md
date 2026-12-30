# Backup Verification Manifest Material Guard Current Evidence

Source commit: `03c5906bd125b9849ef4a9d286fb7a277b4709d3`

HexShield candidate manifest SHA-256 after repin: `05bcc53562e0279485411861c0ce53b4f134ef6e6b11afb46a56502fc23a3041`

## Behavior

Manager backup verification now requires retained backup manifest material before filesystem checksum verification or backup state mutation. A backup must be succeeded or verified, unexpired, have retained archive path/checksum metadata, and have a retained manifest with a nonblank manifest version before `/api/v1/backups/{id}/verify` can report the backup as verified.

Rows with missing retained manifest material return `409 BACKUP_NOT_VERIFIABLE` before archive-path disclosure, filesystem checksum IO, `backup.verified` audit append, status mutation, or persisted verification data. This prevents checksum-only verification from incorrectly reporting `manifestValid=true` for empty retained manifests.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test ./internal/api -run '^TestBackupVerifyRejectsMissingManifestMaterialBeforeMutation$' -count=1 -v` failed because verification returned `200`, set status `verified`, exposed retained path/checksum/manifest markers, and reported `manifestValid=true` from an empty retained manifest.
- Focused regression after implementation: Dockerized `go test ./internal/api -run '^TestBackupVerifyRejectsMissingManifestMaterialBeforeMutation$' -count=1 -v` passed.
- Adjacent API subset: Dockerized `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`, active-index validation and `make secret-scan` passed.
- Expected pre-sync drift: `make docs-check` failed only on reviewed hashes for `services/manager-api/internal/api/backup.go`, `services/manager-api/internal/api/backup_test.go` and `services/manager-api/openapi/openapi.yaml`; `make contract-check-strict` failed only because the HexShield candidate still referenced the prior `hexdns_commit_sha`.

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup verification hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA remain open.
