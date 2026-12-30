# Restore Padded Checksum Guard Evidence

Scope: M4 backup/restore maturity increment for restore planning and non-destructive restore creation. This blocks backup manifest checksum metadata with leading or trailing whitespace during restore planning before archive rehearsal. It is not PostgreSQL WAL/PITR restore, not destructive database replacement, not isolated restore-target evidence, and not production DR certification.

## Current Behavior

- `PlanRestore` now requires manifest archive and artifact checksum fields to already be exact SHA-256 hex values with no whitespace normalization.
- `POST /api/v1/restores/plan` exposes `verify-manifest=blocked` when checksum metadata is padded.
- `POST /api/v1/restores` rejects padded artifact checksum metadata with `RESTORE_PLAN_BLOCKED` before restore job creation or archive rehearsal.
- Valid current backup manifests are unchanged because generated checksums are lower-case 64-character SHA-256 hex strings.

## Expected-Red

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup ./internal/api -run 'TestPlanRestoreBlocksInvalidArtifactMetadata|TestPlanRestoreBlocksMalformedArchiveChecksum|TestRestoreCreateRejectsMalformedManifestArtifactChecksumBeforeRehearsal' -count=1`
- Before implementation, padded artifact and archive checksum values were trimmed by restore planning, leaving `verify-manifest` planned; the public restore-create padded-artifact case continued toward rehearsal and created a failed dry-run job.

## Verification

- Focused Dockerized padded-checksum regression passed after implementation:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup ./internal/api -run 'TestPlanRestoreBlocksInvalidArtifactMetadata|TestPlanRestoreBlocksMalformedArchiveChecksum|TestRestoreCreateRejectsMalformedManifestArtifactChecksumBeforeRehearsal' -count=1`
- Full Manager regression passed:
  - `make test-manager`
- Repository gates passed:
  - `make fmt-check`
  - `make secret-scan`
  - `git diff --check`
  - `python3 scripts/quality/check_hexshield_contract_candidate.py`

## Reviewed Source

- Source commit: `ecbaaf11960e08c5635dca2e24c2e3ebcc324bfb`
- `services/manager-api/internal/backup/backup.go`: `0cf7daaee8d092f271b69e48eed75ac236c2b6925e94f4bac109e2bf9ffa609f`
- `services/manager-api/internal/backup/backup_test.go`: `101624c1cd1579f8b4d2208b9372aece75bdece771ad36d859896f10c626a380`
- `services/manager-api/internal/api/backup_test.go`: `0f7867f7965d039a8ed5aeaae17c716bfc8b1ed76162e8aa523368538b9d7581`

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
