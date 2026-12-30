# Restore Malformed Checksum Guard Evidence

Scope: M4 backup/restore maturity increment for restore planning and non-destructive restore creation. This blocks malformed backup manifest artifact checksum values during restore planning before archive rehearsal. It is not PostgreSQL WAL/PITR restore, not destructive database replacement, not isolated restore-target evidence, and not production DR certification.

## Current Behavior

- `PlanRestore` now requires every backup manifest artifact checksum to be an exact SHA-256 hex value.
- `POST /api/v1/restores/plan` exposes `verify-manifest=blocked` when an artifact checksum is malformed.
- `POST /api/v1/restores` rejects malformed artifact checksum metadata with `RESTORE_PLAN_BLOCKED` before restore job creation or archive rehearsal.
- Valid current backup manifests keep the existing non-destructive rehearsal path.

## Expected-Red

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup ./internal/api -run 'TestPlanRestoreBlocksInvalidArtifactMetadata|TestRestoreCreateRejectsMalformedManifestArtifactChecksumBeforeRehearsal' -count=1`
- Before implementation, the malformed-checksum package case left `verify-manifest` as `planned`, and the public restore-create path returned `202` with a failed dry-run job instead of `RESTORE_PLAN_BLOCKED`.

## Verification

- Focused Dockerized restore checksum regression passed after implementation:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup ./internal/api -run 'TestPlanRestoreBlocksInvalidArtifactMetadata|TestRestoreCreateRejectsMalformedManifestArtifactChecksumBeforeRehearsal' -count=1`
- Full Manager regression passed:
  - `make test-manager`
- Repository gates passed:
  - `make fmt-check`
  - `make secret-scan`
  - `git diff --check`
  - `python3 scripts/quality/check_hexshield_contract_candidate.py`

## Reviewed Source

- Source commit: `b2619b6c64190419ba6dc12acc59b7ea1e185647`
- `services/manager-api/internal/backup/backup.go`: `eb3493fafd117a27d7da3becf130dfd072b8b482ce52e59f5f8aca7e82b7b123`
- `services/manager-api/internal/backup/backup_test.go`: `d0ae33dffc2347fa6a23f3004eeebae6180aaa44b65c3989a6467dafa1be2893`
- `services/manager-api/internal/api/backup_test.go`: `a9171d7b60c5c2ea1ac0a14ab93d5d1afbf04264202e3541b69a51db82bd728b`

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
