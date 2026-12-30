# Backup Support Malformed Manifest Artifact Checksum Read Guard Current Evidence

Source commit: `06e11e450daa1b7948bbc7102aa93770ef90b97b`

HexShield candidate manifest SHA-256 after repin: `a4d319cae53196385a0cfdcfa9695b60601ad38d1b63b0c730f23646a14d6b2f`

## Behavior

Manager backup and support-bundle read surfaces now treat non-empty malformed retained manifest artifact checksum metadata as unavailable artifact material before API disclosure. Backup and support list/detail metadata omit local storage paths, manifest paths, checksums, signatures and inline manifests when the retained inline manifest has a padded or non-SHA-256 artifact `checksumSha256`.

For the same malformed manifest artifact checksum, backup manifest and download reads return `409 BACKUP_ARTIFACT_UNAVAILABLE`, and support-bundle manifest and download reads return `409 SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE`. These denials occur before manifest body, local Manager path, checksum, redaction-policy or signature disclosure. Missing manifest artifact checksum values remain compatible with existing retained-manifest and archive-material behavior.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportArtifactReadsRejectMalformedManifestArtifactChecksumBeforeDisclosure$' -count=1 -v` failed because backup/support list and detail leaked retained local paths, checksums and malformed inline manifest artifact data, while manifest/download reads returned `200`.
- Focused regression after implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportArtifactReadsRejectMalformedManifestArtifactChecksumBeforeDisclosure$' -count=1 -v` passed.
- Adjacent API subset: Dockerized `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`, active-index validation and `make secret-scan` passed.
- HexShield candidate checker passed after repin to `06e11e450daa1b7948bbc7102aa93770ef90b97b`.
- Post-sync gates passed: `make docs-check`, `make fmt-check`, `git diff --check`, active-index validation, `make secret-scan`, `make contract-check-strict` and `make tracker-check`.

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA remain open.
