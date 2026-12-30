# Restore Job Checksum Guard Evidence

Scope: M4 backup/restore maturity increment for restore planning and non-destructive restore creation. This blocks missing, malformed, or padded backup job archive checksum metadata during restore planning before archive rehearsal. It is not PostgreSQL WAL/PITR restore, not destructive database replacement, not isolated restore-target evidence, and not production DR certification.

## Current Behavior

- `PlanRestore` can now validate the stored backup job archive checksum in addition to manifest metadata.
- `POST /api/v1/restores/plan` exposes `verify-archive-checksum=blocked` when the stored backup job checksum is missing, malformed, or padded.
- `POST /api/v1/restores` rejects invalid stored backup job checksums with `RESTORE_PLAN_BLOCKED` before restore job creation or archive rehearsal.
- The blocked plan response and restore denial do not expose the backup storage path or invalid checksum value.

## Expected-Red

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup ./internal/api -run 'TestPlanRestoreBlocksInvalidBackupJobArchiveChecksum|TestRestoreCreateRejectsInvalidBackupJobChecksumBeforeRehearsal' -count=1`
- Before implementation, the backup package could not pass a job checksum into `PlanRestore`, and the public restore plan left `verify-archive-checksum` planned for missing, non-hex, or padded stored job checksums.

## Verification

- Focused Dockerized restore job-checksum regression passed after implementation:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup ./internal/api -run 'TestPlanRestoreBlocksInvalidBackupJobArchiveChecksum|TestRestoreCreateRejectsInvalidBackupJobChecksumBeforeRehearsal' -count=1`
- Full Manager regression passed:
  - `make test-manager`
- Repository gates passed:
  - `make fmt-check`
  - `make secret-scan`
  - `git diff --check`
  - `python3 scripts/quality/check_hexshield_contract_candidate.py`

## Reviewed Source

- Source commit: `8ffa077f078921def9485e8ce055a306a1f8d886`
- `services/manager-api/internal/backup/backup.go`: `3dd3897971da399527a354c45ae6305ad38457b94b8b68e2f062eda5b4c00cde`
- `services/manager-api/internal/backup/backup_test.go`: `e56e7c173ee3dd2b96ba98b1673d0bd88579013ef9025af1fe5ee6d4eb046c89`
- `services/manager-api/internal/api/backup.go`: `2b3a990456313b9d56c768613ce285c90a2a1cdb9d5a489803f5dfcd294ef996`
- `services/manager-api/internal/api/backup_test.go`: `cf354d500c2321e0d4e736bd88298f765c33b419eb03df5de5c662f0014e52a3`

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
