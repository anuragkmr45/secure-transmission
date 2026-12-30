# Restore Archive Material Guard Current Evidence

Source commit: `363e2b1eb7ee1706877288c66cf6cbd6446f147d`

HexShield candidate manifest SHA-256 after repin: `976f2b218779fca5f732d55c84044600b032bff7ecda735ab11a207c8cf0d532`

## Behavior

Manager restore planning and restore creation now require retained backup archive material before manifest validation, restore job creation, archive rehearsal IO, or archive-path disclosure. A backup must be succeeded or verified, unexpired, and have a nonblank retained storage path plus exact SHA-256 checksum metadata before `/api/v1/restores/plan` or `/api/v1/restores` can treat it as restorable.

Rows with missing archive paths or missing/malformed backup-job checksum metadata return `409 BACKUP_NOT_RESTORABLE`. Restore planning remains non-mutating and does not append audit events; restore creation appends `restore.denied` with `BACKUP_NOT_RESTORABLE` and creates no restore job.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test ./internal/api -run '^TestRestorePlanAndCreateRejectMissingArchiveMaterial$' -count=1 -v` failed because restore planning returned `200` with a blocked checksum step instead of rejecting the backup as not restorable.
- Focused regressions after implementation: Dockerized `go test ./internal/api -run 'TestRestore(PlanAndCreateRejectMissingArchiveMaterial|CreateRejectsInvalidBackupJobChecksumBeforeRehearsal)$' -count=1 -v` passed.
- Adjacent API subset: Dockerized `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`, active-index validation and `make secret-scan` passed.
- Expected pre-sync drift: `make docs-check` failed only on reviewed hashes for `services/manager-api/internal/api/backup.go`, `services/manager-api/internal/api/backup_test.go` and `services/manager-api/openapi/openapi.yaml`; `make contract-check-strict` failed only because the HexShield candidate still referenced the prior `hexdns_commit_sha`.

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager restore API hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA remain open.
