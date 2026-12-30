# Backup/Support Manifest Path Exactness Guard Current Evidence

Source commit: `acc1af57c04b0eedffbd777569d0cc74cc69b31c`

HexShield candidate manifest SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Manager backup and support-bundle artifact reads now require retained local
manifest paths to be exact, nonblank, and trim-stable before artifact
disclosure. Rows with leading or trailing whitespace in retained `manifestPath`
are treated as unavailable artifact material before list/detail metadata,
manifest reads, or download metadata can disclose local paths, checksums, inline
manifests, or support redaction-policy metadata.

The existing archive path exactness, checksum grammar, sanitized support row,
reviewed redaction-policy, and retained-manifest readability checks still apply.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test
  ./internal/api -run TestBackupSupportArtifactReadsRejectPaddedManifestPaths
  -count=1 -v` failed because backup/support list/detail leaked retained local
  paths and checksums while manifest/download reads returned `200`.
- Focused regression after implementation: Dockerized `go test ./internal/api
  -run TestBackupSupportArtifactReadsRejectPaddedManifestPaths -count=1 -v`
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
  `10323e72f496dd8d1c160f03032edf8915a1ca1716d48067ab347de13421dc44`
- `services/manager-api/internal/api/backup_test.go`:
  `cb3b9317c424da10c085f5acd7b4a9af3a199b559523768314c12b32a73bc8f6`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`:
  `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read hardening
only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated
restore, recovery reconciliation, production backup custody, clean-target
HDNS-T0398, external acceptance, UAT, release and GA remain open.
