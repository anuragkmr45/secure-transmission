# Restore Invalid Manifest Metadata Guard Evidence

Scope: M4 backup/restore maturity increment for restore planning and non-destructive restore creation. This blocks internally invalid backup manifest artifact metadata during restore planning before archive rehearsal. It is not PostgreSQL WAL/PITR restore, not destructive database replacement, not isolated restore-target evidence, and not production DR certification.

## Current Behavior

- `PlanRestore` now marks `verify-manifest` as `blocked` when backup manifest artifact metadata contains unsafe artifact paths, duplicate artifact paths, or missing artifact checksums.
- `POST /api/v1/restores/plan` exposes the blocked `verify-manifest` step and warning details instead of presenting manifest verification as planned.
- `POST /api/v1/restores` rejects invalid manifest artifact metadata with `RESTORE_PLAN_BLOCKED` before restore job creation or archive rehearsal.
- Valid current backup manifests keep the existing non-destructive rehearsal path.

## Expected-Red

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup ./internal/api -run 'TestPlanRestoreBlocksInvalidArtifactMetadata|TestRestoreCreateRejectsInvalidManifestArtifactMetadataBeforeRehearsal' -count=1`
- Before implementation, all focused cases failed because invalid artifact metadata left `verify-manifest` as `planned`.

## Verification

- Focused Dockerized restore manifest-metadata regression passed after implementation:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup ./internal/api -run 'TestPlanRestoreBlocksInvalidArtifactMetadata|TestRestoreCreateRejectsInvalidManifestArtifactMetadataBeforeRehearsal' -count=1`
- Full Manager regression passed:
  - `make test-manager`
- Repository gates passed:
  - `make fmt-check`
  - `make secret-scan`
  - `git diff --check`
  - `python3 scripts/quality/check_hexshield_contract_candidate.py`

## Reviewed Source

- Source commit: `0751c60d5e36f73efc1b0d31e34fd83126747e9d`
- `services/manager-api/internal/backup/backup.go`: `b20f1d6c0acf114dca1091ef4ce480553ffb1e65cf9377b6b34e9db263a67b2a`
- `services/manager-api/internal/backup/backup_test.go`: `a2f4577655c5b7f533a91c0a6d8b77839519064b543b22beca4e9b3cd25263df`
- `services/manager-api/internal/api/backup_test.go`: `f5964b80b6bb26624bd0acdd42ca33ec4c1aa3bf6ec6f77d1a2249d5e381893e`

## Cleanup

Pre-commit cleanup audit found no project-scoped HexDNS/lab Docker containers, volumes, networks or images, and no `.hexdns-airgap-work/smoke`, `.hexdns-lab`, Python cache or coverage artifacts.

## Remaining Limits

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated destructive restore target or controlled production cutover.
- No recovery epoch assignment after destructive database restore.
- No post-restore Manager/PowerDNS/independent authoritative reconciliation execution.
- No stale-writer rejection proven after a destructive restored database state.
- No actual forward recovery generation after restore.
- No production backup-custody ceremony or independent restore acceptance.

HDNS-B0014 remains In Progress.
