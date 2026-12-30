# Backup Support Malformed Manifest Identity Read Guard Current Evidence

Source commit: `e31f57266bcaf2d3649aae8f756f4956f56e5b0e`

HexShield candidate manifest SHA-256 after repin: `53eb7ebcdd1cc3d72a82a922842e7a1251cfad81e42f659fd4a9dee36327ae46`

## Behavior

Manager backup and support-bundle read surfaces now treat malformed retained top-level manifest identity/list metadata as unavailable artifact material before API disclosure. Backup and support list/detail metadata omit local storage paths, manifest paths, checksums, signatures and inline manifests when retained inline manifests have malformed product/version identity, mismatched `BKP-`/`SUP-` identities, non-canonical UTC timestamps, invalid backup kind/encryption status, malformed section/warning/redaction-policy text, duplicate backup sections, or unsafe backup manifest metadata.

For the same malformed retained manifest identity/list metadata, backup manifest and download reads return `409 BACKUP_ARTIFACT_UNAVAILABLE`, and support-bundle manifest and download reads return `409 SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE`. These denials occur before manifest body, local Manager path, checksum, redaction-policy or signature disclosure.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportArtifactReadsRejectMalformedManifestIdentityBeforeDisclosure$' -count=1 -v` failed because backup/support list and detail leaked retained local paths, checksums and inline manifest identity/list data, while manifest/download reads returned `200`.
- Focused regression after implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportArtifactReadsRejectMalformedManifestIdentityBeforeDisclosure$' -count=1 -v` passed.
- Adjacent API subset: Dockerized `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`, active-index validation and `make secret-scan` passed; `make contract-check-strict` failed only on stale HexShield candidate material after the Manager OpenAPI source change and before this evidence repin.
- HexShield candidate checker passed after repin to `e31f57266bcaf2d3649aae8f756f4956f56e5b0e`.
- Post-sync gates passed: `make docs-check`, `make fmt-check`, `git diff --check`, active-index validation, `make secret-scan`, `make contract-check-strict` and `make tracker-check`.

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA remain open.
