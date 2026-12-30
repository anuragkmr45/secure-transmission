# Backup/Support Manifest Identity List Count Guard Current Evidence

Source commit: `3d394856516fcf1951431091ce7248d95a16e55a`

HexShield candidate manifest SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Manager backup and support-bundle artifact reads now reject retained manifest
identity text lists with more than 128 values. Excessive backup `sections` or
support `warnings` lists are treated as unavailable artifact material before
list/detail metadata, manifest reads, or download metadata can disclose local
paths, checksums, inline manifests, or support redaction-policy metadata.

The existing per-value text, duplicate-section, archive checksum, artifact
count, artifact path/name, identity, local artifact path, and support redaction
policy guards still apply.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test
  ./internal/api -run
  TestBackupSupportArtifactReadsRejectExcessiveManifestIdentityLists -count=1
  -v` failed because backup/support list/detail leaked retained manifest
  metadata while manifest/download reads returned `200`.
- Focused regression after implementation: Dockerized `go test ./internal/api
  -run TestBackupSupportArtifactReadsRejectExcessiveManifestIdentityLists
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
  `b9e8df63f07b9feda6c51418f4534d7f20ed8f4d07c566192aa7039146395e64`
- `services/manager-api/internal/api/backup_test.go`:
  `a5baa7fc8e03abb871fd3661fb270483565721aeefea829b3923bb1ed5614e23`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`:
  `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read hardening
only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated
restore, recovery reconciliation, production backup custody, clean-target
HDNS-T0398, external acceptance, UAT, release and GA remain open.
