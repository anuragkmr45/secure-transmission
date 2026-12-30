# Backup/Support Manifest Artifact Path Control Guard Current Evidence

Source commit: `1002b79c029f1cdc1fdd6447b10fea7aca7d9739`

HexShield candidate manifest SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Manager backup and support-bundle artifact reads now reject retained manifest
artifact paths that are not valid UTF-8 or that contain control characters.
Control-bearing retained manifest artifact `path` or `name` values are treated
as unavailable artifact material before list/detail metadata, manifest reads, or
download metadata can disclose local paths, checksums, inline manifests, or
support redaction-policy metadata.

The existing absolute-path, traversal, duplicate-path, path/name mismatch,
checksum, identity, and local artifact path guards still apply.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test
  ./internal/api -run
  TestBackupSupportArtifactReadsRejectControlManifestArtifactPaths -count=1 -v`
  failed because backup/support list/detail leaked retained artifact metadata
  while manifest/download reads returned `200`.
- Focused regression after implementation: Dockerized `go test ./internal/api
  -run TestBackupSupportArtifactReadsRejectControlManifestArtifactPaths
  -count=1 -v` passed.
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
  `a9063989c4aa3fb4fc6d6ac62f9b7f27c56c4879aac918cf0ac9b0ec402deffd`
- `services/manager-api/internal/api/backup_test.go`:
  `a82d84a8e7a3c6b231be44c4adb5e062eac072b8887154173ae54f59cb9b96fa`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`:
  `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read hardening
only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated
restore, recovery reconciliation, production backup custody, clean-target
HDNS-T0398, external acceptance, UAT, release and GA remain open.
