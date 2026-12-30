# Backup Support Missing Manifest Artifact Checksum Read Guard Current Evidence

Source commit: `e9ca79b0cc04ec0c6e39cc324d6aeda921f269e6`

HexShield candidate manifest SHA-256 after repin: `1e1b6ea2f26ccd704198cf20f04dc9b39d51e64c1624dc092ed66be794aab606`

## Behavior

Manager backup and support-bundle read surfaces now treat missing retained manifest artifact checksum metadata as unavailable artifact material before API disclosure. Backup and support list/detail metadata omit local storage paths, manifest paths, checksums, signatures and inline manifests when any retained inline manifest artifact has an empty or whitespace-only `checksumSha256`.

For the same missing manifest artifact checksum, backup manifest and download reads return `409 BACKUP_ARTIFACT_UNAVAILABLE`, and support-bundle manifest and download reads return `409 SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE`. These denials occur before manifest body, local Manager path, checksum, redaction-policy or signature disclosure.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportArtifactReadsRejectMissingManifestArtifactChecksumBeforeDisclosure$' -count=1 -v` failed because backup/support list and detail leaked retained local paths, checksums and inline manifest artifact data, while manifest/download reads returned `200`.
- Focused regression after implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportArtifactReadsRejectMissingManifestArtifactChecksumBeforeDisclosure$' -count=1 -v` passed.
- Adjacent API subset: Dockerized `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`, active-index validation and `make secret-scan` passed.
- HexShield candidate checker passed after repin to `e9ca79b0cc04ec0c6e39cc324d6aeda921f269e6`.
- Post-sync gates passed: `make docs-check`, `make fmt-check`, `git diff --check`, active-index validation, `make secret-scan`, `make contract-check-strict` and `make tracker-check`.

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA remain open.
