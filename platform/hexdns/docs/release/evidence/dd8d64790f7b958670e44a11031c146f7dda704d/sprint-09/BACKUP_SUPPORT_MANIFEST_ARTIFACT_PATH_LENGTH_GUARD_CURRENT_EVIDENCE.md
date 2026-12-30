# Backup/Support Manifest Artifact Path Length Guard Current Evidence

Source commit: `2e26ab94396a7f8e6d267bdf3ca071928ee14b48`

HexShield candidate manifest SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Manager backup and support-bundle artifact reads now reject retained manifest
artifact paths longer than 512 bytes. Overlong retained manifest artifact
`path` or `name` values are treated as unavailable artifact material before
list/detail metadata, manifest reads, or download metadata can disclose local
paths, checksums, inline manifests, or support redaction-policy metadata.

The existing absolute-path, traversal, duplicate-path, path/name mismatch,
checksum, identity, UTF-8, control-character, and local artifact path guards
still apply.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test
  ./internal/api -run
  TestBackupSupportArtifactReadsRejectOverlongManifestArtifactPaths -count=1 -v`
  failed because backup/support list/detail leaked retained artifact metadata
  while manifest/download reads returned `200`.
- Focused regression after implementation: Dockerized `go test ./internal/api
  -run TestBackupSupportArtifactReadsRejectOverlongManifestArtifactPaths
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
  `7b4c749bcc959128004cc141d66348d744c8d62e89cf66edf3ba4d7993293c4f`
- `services/manager-api/internal/api/backup_test.go`:
  `d4aaab1481b57a0c802fde08530a5918ccc2e11b7132072573815bce5608b728`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`:
  `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read hardening
only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated
restore, recovery reconciliation, production backup custody, clean-target
HDNS-T0398, external acceptance, UAT, release and GA remain open.
