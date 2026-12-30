# Backup Support Manifest Material Disclosure Guard Current Evidence

Source commit: `361db549565588e5926f3fc0b357b54769340ec1`

HexShield candidate manifest SHA-256 after repin: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Manager backup and support-bundle metadata/download read surfaces now require retained inline manifest material before disclosing artifact paths or checksums.

Backup/support manifest endpoints keep the existing two-step behavior: if the artifact row is otherwise readable but retained inline manifest material is missing or empty, manifest reads return `409 BACKUP_MANIFEST_UNAVAILABLE` or `409 SUPPORT_BUNDLE_MANIFEST_UNAVAILABLE` without local path disclosure. List/detail metadata now redact local storage paths, manifest paths, checksums, signatures and inline manifests for the same missing-manifest condition. Download metadata now returns `409 BACKUP_ARTIFACT_UNAVAILABLE` or `409 SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE` before local Manager path or checksum disclosure.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportManifestReadsRejectMissingManifestMaterial$' -count=1 -v` failed because backup/support list/detail leaked retained local paths and checksums for empty retained manifests, and backup/support download reads returned `200`.
- Focused regression after implementation: Dockerized `go test ./internal/api -run '^TestBackupSupportManifestReadsRejectMissingManifestMaterial$' -count=1 -v` passed, including the existing manifest-unavailable cases.
- Adjacent API subset: Dockerized `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`, active-index validation and `make secret-scan` passed; `make contract-check-strict` failed only on stale HexShield candidate material after the Manager OpenAPI source change and before this evidence repin.
- HexShield candidate checker passed after repin to `361db549565588e5926f3fc0b357b54769340ec1`.
- Post-sync gates passed: `make docs-check`, `make fmt-check`, `git diff --check`, active-index validation, `make secret-scan`, `make contract-check-strict` and `make tracker-check`.

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA remain open.
