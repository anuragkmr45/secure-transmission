# Backup Support Manifest Row Identity Mismatch Read Guard Current Evidence

Source commit: `5218080f4bb7c4dbfcea3a58a323a73c6c9fbc5f`

HexShield candidate manifest SHA-256 after repin: `059321e227059bc106fc4a77fea2f6fbb8127657af3684043edb3d8d941d984c`

## Behavior

Manager backup and support-bundle read surfaces now treat retained manifest metadata that contradicts its retained row as unavailable artifact material before API disclosure. Backup retained manifests must match the backup row `backupNumber`, `kind`, and `encryptionStatus`; support-bundle retained manifests must match the support row `bundleNumber` and `sanitized` state.

When those row/manifest identity fields are contradictory, backup and support list/detail metadata omit local storage paths, manifest paths, checksums, signatures and inline manifests. Backup manifest/download reads return `409 BACKUP_ARTIFACT_UNAVAILABLE`, and support-bundle manifest/download reads return `409 SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE` before manifest body, local Manager path, checksum, redaction-policy or signature disclosure.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportArtifactReadsRejectManifestRowIdentityMismatchBeforeDisclosure$' -count=1 -v` failed because backup/support list and detail leaked retained local paths, checksums and inline manifest row-contradictory data, while manifest/download reads returned `200`.
- Focused regression after implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportArtifactReadsRejectManifestRowIdentityMismatchBeforeDisclosure$' -count=1 -v` passed.
- Adjacent API subset: Dockerized `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`, active-index validation and `make secret-scan` passed; `make contract-check-strict` failed only on stale HexShield candidate material after the Manager OpenAPI source change and before this evidence repin.
- HexShield candidate checker passed after repin to `5218080f4bb7c4dbfcea3a58a323a73c6c9fbc5f`.
- Post-sync gates passed: `make docs-check`, `make fmt-check`, `git diff --check`, active-index validation, `make secret-scan`, `make contract-check-strict` and `make tracker-check`.

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA remain open.
