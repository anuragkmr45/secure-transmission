# Restore Malformed Archive Checksum Guard Evidence

Scope: M4 backup/restore maturity increment for restore planning and non-destructive restore creation. This blocks malformed backup manifest archive checksum metadata during restore planning before archive rehearsal. It is not PostgreSQL WAL/PITR restore, not destructive database replacement, not isolated restore-target evidence, and not production DR certification.

## Current Behavior

- `PlanRestore` now requires a present backup manifest `archiveChecksumSha256` value to be exact SHA-256 hex.
- `POST /api/v1/restores/plan` exposes `verify-manifest=blocked` when manifest archive checksum metadata is malformed.
- `POST /api/v1/restores` rejects malformed archive checksum metadata with `RESTORE_PLAN_BLOCKED` before restore job creation or archive rehearsal.
- Backward compatibility is preserved for older manifests that omit `archiveChecksumSha256`; archive checksum verification still occurs during non-destructive rehearsal.

## Expected-Red

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup ./internal/api -run 'TestPlanRestoreBlocksMalformedArchiveChecksum|TestRestoreCreateRejectsMalformedManifestArchiveChecksumBeforeRehearsal' -count=1`
- Before implementation, malformed manifest archive checksums left `verify-manifest` as `planned`, and the public restore-create path could continue toward rehearsal instead of returning `RESTORE_PLAN_BLOCKED`.

## Verification

- Focused Dockerized restore archive-checksum regression passed after implementation:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup ./internal/api -run 'TestPlanRestoreBlocksMalformedArchiveChecksum|TestRestoreCreateRejectsMalformedManifestArchiveChecksumBeforeRehearsal' -count=1`
- Full Manager regression passed:
  - `make test-manager`
- Repository gates passed:
  - `make fmt-check`
  - `make secret-scan`
  - `git diff --check`
  - `python3 scripts/quality/check_hexshield_contract_candidate.py`

## Reviewed Source

- Source commit: `9629afbc4acf828e6bddeb879100ee5426bd1f3c`
- `services/manager-api/internal/backup/backup.go`: `c953722393fd6124543654285e1f92ecfc399ce2f72c9c557b3ed29073776915`
- `services/manager-api/internal/backup/backup_test.go`: `c5be7ed2c22b89e62cc4c4f5e44d3ad14f5542fc6674c2007adfad5f2c0feecd`
- `services/manager-api/internal/api/backup_test.go`: `bdfe70a7c02a3c54b8b88365ce376adcc2606d5404f7c7f2a01d03355b83ea10`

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
