# Backup/Support Archive Path Exactness Guard Current Evidence

Source commit: `6510e669e6d3dea1aa51a176267ee12692cd22d3`

HexShield candidate manifest SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Manager backup and support-bundle artifact reads now require retained archive
storage paths to be exact, nonblank, and trim-stable before artifact disclosure.
Rows with leading or trailing whitespace in retained `storagePath` are treated as
unavailable artifact material before manifest or download reads can disclose
local paths, manifest paths, checksums, inline manifests, or support redaction
policy metadata.

The existing checksum grammar and retained-manifest readability checks still
apply. This change only tightens the archive material predicate shared by
backup verification/restore eligibility and backup/support artifact reads.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test
  ./internal/api -run TestBackupSupportArtifactReadsRejectPaddedArchivePaths
  -count=1 -v` failed because backup/support manifest and download reads
  returned `200` and exposed padded local archive paths.
- Focused regression after implementation: Dockerized `go test ./internal/api
  -run TestBackupSupportArtifactReadsRejectPaddedArchivePaths -count=1 -v`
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
  `ea7f45fba6944a19ddd02ecac717a0c75c2302ff7fa1cb5a6f22392c24f285d0`
- `services/manager-api/internal/api/backup_test.go`:
  `5d8f4a09e22b3f0a8e5576f443d1a011b3c1573fd5b000caa25de900c97c72b5`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`:
  `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read hardening
only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated
restore, recovery reconciliation, production backup custody, clean-target
HDNS-T0398, external acceptance, UAT, release and GA remain open.
