# Backup/Support Local Path Control Guard Current Evidence

Source commit: `15a47b85cb420d8c0290b286aed16ec1d842f63f`

HexShield candidate manifest SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Manager backup and support-bundle artifact reads now reject retained local
artifact paths that are not valid UTF-8 or that contain control characters.
Control-bearing retained `storagePath` or `manifestPath` values are treated as
unavailable artifact material before list/detail metadata, manifest reads, or
download metadata can disclose local paths, checksums, inline manifests, or
support redaction-policy metadata.

The existing exactness checks for nonblank trim-stable archive and manifest
paths still apply.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test
  ./internal/api -run TestBackupSupportArtifactReadsRejectControlLocalPaths
  -count=1 -v` failed because backup/support list/detail leaked retained local
  paths and checksums while manifest/download reads returned `200`.
- Focused regression after implementation: Dockerized `go test ./internal/api
  -run TestBackupSupportArtifactReadsRejectControlLocalPaths -count=1 -v`
  passed.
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
  `b87f170146a915341a003b91017e1248f5cfd871392399829d2e85dbe8bbfffb`
- `services/manager-api/internal/api/backup_test.go`:
  `095346919a417e7b7412366dd4420dcc78b250c7de0d8a0f35e0846100aee5b4`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`:
  `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read hardening
only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated
restore, recovery reconciliation, production backup custody, clean-target
HDNS-T0398, external acceptance, UAT, release and GA remain open.
