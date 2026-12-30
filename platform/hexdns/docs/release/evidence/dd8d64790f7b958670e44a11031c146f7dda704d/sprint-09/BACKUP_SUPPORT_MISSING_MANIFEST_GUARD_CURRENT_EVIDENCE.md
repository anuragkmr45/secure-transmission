# Backup/Support Missing Manifest Guard Current Evidence

Source commit: `44c57261c30777b6b1a0a037e0600a9838053443`

HexShield candidate manifest SHA-256 after repin: `3a8905dd11b8403071a86374ae157547d881995333a00a4e91d2d11a9cfb1365`

## Behavior

Manager backup and support-bundle manifest reads now require retained manifest material before returning `200`. A succeeded or verified, unexpired backup whose stored manifest pointer is nil or whose manifest version is blank returns `409 BACKUP_MANIFEST_UNAVAILABLE`. A succeeded, unexpired support bundle with missing or blank manifest material returns `409 SUPPORT_BUNDLE_MANIFEST_UNAVAILABLE`.

The missing-manifest error path does not disclose local archive paths, manifest paths, checksums, support redaction policy details or fallback manifest-path metadata.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportManifestReadsRejectMissingManifestMaterial$' -count=1 -v` failed because backup and support manifest reads returned `200` with empty manifest bodies.
- Focused regression after implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportManifestReadsRejectMissingManifestMaterial$' -count=1 -v` passed.
- Adjacent API subset: Dockerized `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`, active-index validation and `make secret-scan` passed.
- Expected pre-sync drift: `make docs-check` failed only on reviewed hashes for `services/manager-api/internal/api/backup.go`, `services/manager-api/internal/api/backup_test.go` and `services/manager-api/openapi/openapi.yaml`; `make contract-check-strict` failed only because the HexShield candidate still referenced the prior `hexdns_commit_sha`.

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support manifest-read hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA remain open.
