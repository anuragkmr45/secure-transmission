# Restore Manifest Material Guard Current Evidence

Source commit: `31ef7dd836b87072293191d3649d4667df0d66ae`

HexShield candidate manifest SHA-256 after repin: `f4fc4537be9f0d3cafcdc8bc139fd6af784319b27497e636749430f33f9a3b75`

## Behavior

Manager restore planning and restore creation now require retained backup manifest material before manifest validation, restore job creation, archive rehearsal IO, or archive-path disclosure. A backup must be succeeded or verified, unexpired, have retained archive path/checksum metadata, and have a retained manifest with a nonblank manifest version before `/api/v1/restores/plan` or `/api/v1/restores` can treat it as restorable.

Rows with missing retained manifest material return `409 BACKUP_NOT_RESTORABLE`. Restore planning remains non-mutating and does not append audit events; restore creation appends `restore.denied` with `BACKUP_NOT_RESTORABLE` and creates no restore job.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test ./internal/api -run '^TestRestorePlanAndCreateRejectMissingManifestMaterial$' -count=1 -v` failed because restore planning returned `200` with a detailed blocked plan derived from an empty retained manifest.
- Focused regression after implementation: Dockerized `go test ./internal/api -run '^TestRestorePlanAndCreateRejectMissingManifestMaterial$' -count=1 -v` passed.
- Adjacent API subset: Dockerized `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`, active-index validation and `make secret-scan` passed.
- Expected pre-sync drift: `make docs-check` failed only on reviewed hashes for `services/manager-api/internal/api/backup.go`, `services/manager-api/internal/api/backup_test.go` and `services/manager-api/openapi/openapi.yaml`; `make contract-check-strict` failed only because the HexShield candidate still referenced the prior `hexdns_commit_sha`.

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager restore API hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA remain open.
