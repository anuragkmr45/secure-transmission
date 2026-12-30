# Backup/Support Manifest Artifact Count Guard Current Evidence

Source commit: `57acccf6e3a7435220e5b5fec137ef19d4830bd8`

HexShield candidate manifest SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Manager backup and support-bundle artifact reads now reject retained inline
manifests with more than 512 artifacts. Excessive retained manifest artifact
lists are treated as unavailable artifact material before list/detail metadata,
manifest reads, or download metadata can disclose local paths, checksums, inline
manifests, or support redaction-policy metadata.

The existing absolute-path, traversal, duplicate-path, path/name mismatch,
checksum, identity, UTF-8, control-character, local artifact path, and manifest
artifact path-length guards still apply.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test
  ./internal/api -run
  TestBackupSupportArtifactReadsRejectExcessiveManifestArtifacts -count=1 -v`
  failed because backup/support list/detail leaked retained artifact metadata
  while manifest/download reads returned `200`.
- Focused regression after implementation: Dockerized `go test ./internal/api
  -run TestBackupSupportArtifactReadsRejectExcessiveManifestArtifacts -count=1
  -v` passed.
- Adjacent API subset: Dockerized `go test ./internal/api -run
  'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`,
  active-index validation, `make secret-scan`, and `make contract-check-strict`
  passed.
- HexShield candidate checker passed without repin because this source-only
  guard did not change OpenAPI contract material.

## Source Hashes

- `services/manager-api/internal/api/backup.go`:
  `20187d5daee140a1ea792f573d14cfed72687f892191355a93a4bdb65137d048`
- `services/manager-api/internal/api/backup_test.go`:
  `a671c18238b8db4be86862f7b42c72ff58cc1e359577e51fe7979d142ae1298c`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`:
  `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read hardening
only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated
restore, recovery reconciliation, production backup custody, clean-target
HDNS-T0398, external acceptance, UAT, release and GA remain open.
