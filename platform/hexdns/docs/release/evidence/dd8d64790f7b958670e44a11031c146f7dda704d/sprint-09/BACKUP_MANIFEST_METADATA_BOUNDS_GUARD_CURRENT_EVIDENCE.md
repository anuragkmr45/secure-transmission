# Backup Manifest Metadata Bounds Guard Current Evidence

Source commit: `6bdc6086695c86ae1100b2d088d063ea2dd57185`

HexShield candidate manifest SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Manager backup artifact reads now reject retained backup manifest metadata that
exceeds bounded read limits. Metadata map keys must be valid bounded text,
metadata string values must be valid bounded text, nested maps/lists are bounded
by depth and fanout, and the existing sensitive-value checks still apply before
list/detail metadata, manifest reads, or download metadata can disclose local
paths, checksums, inline manifests, or retained metadata.

Support bundle manifests do not include the free-form backup `metadata` map; the
support fixed-field metadata remains covered by the existing support manifest
identity, artifact, redaction-policy, and list-count guards.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test
  ./internal/api -run
  TestBackupArtifactReadsRejectOverlongManifestMetadataBeforeDisclosure
  -count=1 -v` failed because backup list/detail leaked retained metadata while
  manifest/download reads returned `200`.
- Focused regression after implementation: Dockerized `go test ./internal/api
  -run TestBackupArtifactReadsRejectOverlongManifestMetadataBeforeDisclosure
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
  `22197db968e7f2efe9e98a773541232814e0c45e7e215d95203d48e033121b3a`
- `services/manager-api/internal/api/backup_test.go`:
  `8d2e18d090b241f3e79ec4e83bb80c724acd41d2775c08d6639c5c18e3723d27`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`:
  `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup artifact-read hardening only. Real
archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore,
recovery reconciliation, production backup custody, clean-target HDNS-T0398,
external acceptance, UAT, release and GA remain open.
