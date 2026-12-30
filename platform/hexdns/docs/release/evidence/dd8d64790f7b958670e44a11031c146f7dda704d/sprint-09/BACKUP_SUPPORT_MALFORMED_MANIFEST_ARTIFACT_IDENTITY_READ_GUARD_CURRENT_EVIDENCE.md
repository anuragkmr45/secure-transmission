# Backup Support Malformed Manifest Artifact Identity Read Guard Current Evidence

Source commit: `15b17c72769abc91af634435b8de6952804e1374`

HexShield candidate manifest SHA-256 after repin: `407d82ef0356de0ff42928c3a7862104272582e76c68bcce06bd411265c7d077`

## Behavior

Manager backup and support-bundle read surfaces now treat malformed retained manifest artifact identity/path metadata as unavailable artifact material before API disclosure. Backup and support list/detail metadata omit local storage paths, manifest paths, checksums, signatures and inline manifests when retained inline manifest artifacts have non-canonical paths, duplicate paths, name/path mismatches, negative sizes, malformed optional identity fields or malformed artifact timestamps.

For the same malformed manifest artifact identity metadata, backup manifest and download reads return `409 BACKUP_ARTIFACT_UNAVAILABLE`, and support-bundle manifest and download reads return `409 SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE`. These denials occur before manifest body, local Manager path, checksum, redaction-policy or signature disclosure.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportArtifactReadsRejectMalformedManifestArtifactIdentityBeforeDisclosure$' -count=1 -v` failed because backup/support list and detail leaked retained local paths, checksums and inline manifest artifact identity data, while manifest/download reads returned `200`.
- Focused regression after implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportArtifactReadsRejectMalformedManifestArtifactIdentityBeforeDisclosure$' -count=1 -v` passed.
- Adjacent API subset: Dockerized `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`, active-index validation and `make secret-scan` passed.
- HexShield candidate checker passed after repin to `15b17c72769abc91af634435b8de6952804e1374`.
- Post-sync gates passed: `make docs-check`, `make fmt-check`, `git diff --check`, active-index validation, `make secret-scan`, `make contract-check-strict` and `make tracker-check`.

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA remain open.
