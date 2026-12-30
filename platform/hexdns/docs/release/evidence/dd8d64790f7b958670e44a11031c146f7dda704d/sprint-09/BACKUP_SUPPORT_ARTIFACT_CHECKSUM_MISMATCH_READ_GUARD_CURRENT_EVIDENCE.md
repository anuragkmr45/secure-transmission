# Backup Support Artifact Checksum Mismatch Read Guard Current Evidence

Source commit: `7277f7c413f19f74cea89c7ed0bea7906bf82718`

HexShield candidate manifest SHA-256 after repin: `21e7eb4b9a30896c26ed6976e0ee6db268204d086cc6574ea315c6fe938bc5ea`

## Behavior

Manager backup and support-bundle read surfaces now treat contradictory retained archive checksum metadata as unavailable artifact material before API disclosure. When a retained inline manifest carries a syntactically valid `archiveChecksumSha256` that differs from the backup job or support bundle `checksumSha256`, list/detail metadata omits local storage paths, manifest paths, checksums, signatures and inline manifests.

For the same mismatch, backup manifest and download reads return `409 BACKUP_ARTIFACT_UNAVAILABLE`, and support-bundle manifest and download reads return `409 SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE`. These denials occur before manifest body, local Manager path, checksum, redaction-policy or signature disclosure. Missing or malformed manifest archive checksums remain governed by the existing retained-manifest and archive-material guards.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportArtifactReadsRejectManifestArchiveChecksumMismatchBeforeDisclosure$' -count=1 -v` failed because backup/support list and detail leaked retained local paths, checksums and inline manifest data, while manifest/download reads returned `200`.
- Focused regression after implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportArtifactReadsRejectManifestArchiveChecksumMismatchBeforeDisclosure$' -count=1 -v` passed.
- Adjacent API subset: Dockerized `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`, active-index validation and `make secret-scan` passed.
- Expected pre-sync drift: `make docs-check` is expected to fail only on reviewed hashes for `services/manager-api/internal/api/backup.go`, `services/manager-api/internal/api/backup_test.go` and `services/manager-api/openapi/openapi.yaml`; `make contract-check-strict` is expected to fail only because the HexShield candidate still references the prior `hexdns_commit_sha` before this evidence sync.
- HexShield candidate checker passed after repin to `7277f7c413f19f74cea89c7ed0bea7906bf82718`.
- Post-sync gates passed: `make docs-check`, `make fmt-check`, `git diff --check`, active-index validation, `make secret-scan`, `make contract-check-strict` and `make tracker-check`.

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA remain open.
