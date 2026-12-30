# Backup/Support Manifest Artifact Size Guard Evidence

Source commit: `a00ea6ab318bc82755b48219fc2352d543b288cf`

HexShield candidate SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Manager backup and support-bundle artifact reads now reject retained manifest artifact `sizeBytes` values outside the bounded artifact metadata range before disclosing local paths, checksums, inline manifests, redaction policy, or download metadata.

Restore planning and restore rehearsal use the same artifact-size ceiling, so an excessive retained `sizeBytes` value blocks manifest verification as invalid artifact metadata instead of reaching archive IO and reporting a size mismatch.

## Verification

- Expected-red focused Dockerized regression failed before implementation because backup/support list and detail responses leaked retained local paths and excessive manifest artifact size metadata while manifest/download reads returned `200`.
- Focused Dockerized regressions pass after implementation:
  - `TestBackupSupportArtifactReadsRejectExcessiveManifestArtifactSizeBeforeDisclosure`
  - `TestPlanRestoreBlocksInvalidArtifactMetadata/excessive_size`
  - `TestRehearseRestoreArchiveFailsExcessiveManifestArtifactSize`
- Adjacent Dockerized Manager API/backup package subset passes:
  - `go test ./internal/api ./internal/backup -run 'Test(Backup|Restore|SupportBundle)|TestPlanRestore|TestRehearseRestoreArchive' -count=1 -v`
- `make test-manager` passes.
- Source gates before evidence sync pass:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
- HexShield integration candidate checker passes unchanged with SHA-256 `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`.

## Source Hashes

- `services/manager-api/internal/api/backup.go`: `569da62e0408d0c2c2efab14de8ac07eadbca502cd9cdd85fb85e377db7059a3`
- `services/manager-api/internal/api/backup_test.go`: `a5dae372dcd64383d64e4516960c3fac96e091df5548c8d8cf7000774efdfe24`
- `services/manager-api/internal/backup/backup.go`: `6fae3a4bfb187e9b0f117835e433f3e75404fe04b27cdefd6ddd63c7f5a416f2`
- `services/manager-api/internal/backup/backup_test.go`: `3861caf7cfec5a13c9f7fbf7ca8355831e00b2bbe12ea327d5f1ffaa53e2e9eb`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read and restore metadata hardening only. PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
