# Backup Support Malformed Manifest Checksum Read Guard Current Evidence

Source commit: `6a72a35f25327320e48aa271fb7b5e49b7c473aa`

HexShield candidate manifest SHA-256 after repin: `203c95c5b8f88d39ed7af0b24ec9ae4f14f16768148b84b11f5db98bb03ccc49`

## Behavior

Manager backup and support-bundle read surfaces now treat non-empty malformed retained manifest archive checksum metadata as unavailable artifact material before API disclosure. Backup and support list/detail metadata omit local storage paths, manifest paths, checksums, signatures and inline manifests when the retained inline manifest has a padded or non-SHA-256 `archiveChecksumSha256`.

For the same malformed manifest checksum, backup manifest and download reads return `409 BACKUP_ARTIFACT_UNAVAILABLE`, and support-bundle manifest and download reads return `409 SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE`. These denials occur before manifest body, local Manager path, checksum, redaction-policy or signature disclosure. Missing manifest checksum values remain compatible with existing retained-manifest and archive-material behavior.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportArtifactReadsRejectMalformedManifestArchiveChecksumBeforeDisclosure$' -count=1 -v` failed because backup/support list and detail leaked retained local paths, checksums and malformed inline manifest data, while manifest/download reads returned `200`.
- Focused regression after implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportArtifactReadsRejectMalformedManifestArchiveChecksumBeforeDisclosure$' -count=1 -v` passed.
- Adjacent API subset: Dockerized `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`, active-index validation and `make secret-scan` passed.
- Expected pre-sync drift: `make docs-check` is expected to fail only on reviewed hashes for `services/manager-api/internal/api/backup.go`, `services/manager-api/internal/api/backup_test.go` and `services/manager-api/openapi/openapi.yaml`; `make contract-check-strict` is expected to fail only because the HexShield candidate still references the prior `hexdns_commit_sha` before this evidence sync.
- HexShield candidate checker passed after repin to `6a72a35f25327320e48aa271fb7b5e49b7c473aa`.
- Post-sync gates passed: `make docs-check`, `make fmt-check`, `git diff --check`, active-index validation, `make secret-scan`, `make contract-check-strict` and `make tracker-check`.

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA remain open.
