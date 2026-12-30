# Backup/Support Archive Size Guard Evidence

Source commit: `2f09726b968f57724e906bc6f7e14bfcc7085ba9`

HexShield candidate SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Manager backup and support-bundle artifact reads now reject retained row archive `sizeBytes` values outside the bounded artifact metadata range before disclosing local paths, checksums, inline manifests, support redaction policy, or download metadata.

Backup restore planning, restore rehearsal, and verification use the same archive material predicate, so an excessive retained archive row size is treated as unavailable archive metadata before restore/verify archive IO.

When artifact metadata is unavailable, list/detail responses redact storage path, manifest path, checksum, signature, inline manifest, and the suspect row size while preserving the durable row identity and lifecycle fields.

## Verification

- Expected-red focused Dockerized regression failed before implementation because backup/support list and detail responses leaked retained local paths, checksums, inline manifest data, and excessive archive `sizeBytes` while manifest/download reads returned `200`.
- Focused Dockerized regression passes after implementation:
  - `TestBackupSupportArtifactReadsRejectExcessiveArchiveSizeBeforeDisclosure`
- Adjacent Dockerized Manager API subset passes:
  - `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v`
- `make test-manager` passes.
- Source gates before evidence sync pass:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
- HexShield integration candidate checker passes unchanged with SHA-256 `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`.

## Source Hashes

- `services/manager-api/internal/api/backup.go`: `0e794d7bb5028580621fc22bd9b8d68d53601d9b3bf3757cebc4af87853b2c58`
- `services/manager-api/internal/api/backup_test.go`: `b4a54677c79e0484721ba5cd5e3d62aafe5d70b312208df094d4e28bb4f6c75f`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read and restore/verification metadata hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
