# Restore Unsupported Manifest Version Guard Evidence

Scope: M4 backup/restore maturity increment for restore planning and non-destructive restore creation. This blocks unsupported backup manifest versions during restore planning before archive rehearsal. It is not PostgreSQL WAL/PITR restore, not destructive database replacement, not isolated restore-target evidence, and not production DR certification.

## Current Behavior

- `PlanRestore` now marks `verify-manifest` as `blocked` when `manifestVersion` is not the supported HexDNS backup manifest version.
- `POST /api/v1/restores/plan` exposes the blocked `verify-manifest` step and a warning instead of presenting manifest verification as planned.
- `POST /api/v1/restores` now rejects unsupported manifest versions with `RESTORE_PLAN_BLOCKED` before restore job creation or archive rehearsal.
- Supported manifest versions keep the existing non-destructive rehearsal behavior.

## Expected-Red

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup ./internal/api -run 'TestPlanRestoreBlocksUnsupportedManifestVersion|TestRestoreCreateRejectsUnsupportedManifestVersionBeforeRehearsal' -count=1`
- Before implementation, both focused tests failed because `verify-manifest` remained `planned` for unsupported manifest versions.

## Verification

- Focused Dockerized restore manifest-version regression passed after implementation:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup ./internal/api -run 'TestPlanRestoreBlocksUnsupportedManifestVersion|TestRestoreCreateRejectsUnsupportedManifestVersionBeforeRehearsal' -count=1`
- Full Manager regression passed:
  - `make test-manager`
- Repository gates passed:
  - `make fmt-check`
  - `make secret-scan`
  - `git diff --check`
  - `python3 scripts/quality/check_hexshield_contract_candidate.py`

## Reviewed Source

- Source commit: `2cf9bdf74cbee7c46c9ca4aaf3318b47aedf4b47`
- `services/manager-api/internal/api/backup.go`: `9fcabe2ce041d7dee1e322fffa51535932964b7bf9985a0cd83864520ca7c788`
- `services/manager-api/internal/api/backup_test.go`: `16c6d749f18dea20b041686a2b286b098c052e3b7b185eb4d1675565f73cbf9e`
- `services/manager-api/internal/backup/backup.go`: `25bbc468f3db2ca39e36221c4e1047ae932c03c711e8d4be059d4ca3e0d66d65`
- `services/manager-api/internal/backup/backup_test.go`: `c255e12326b777adfec08da76f07a8ca615131f16182a1bbde4a204a0440c2d3`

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
