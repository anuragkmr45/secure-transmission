# Restore Replay-Safety Baseline and Recovery Metadata API Current Evidence

Scope: M4 backup/restore maturity increment for non-destructive restore rehearsal. This slice fixes replay-safety handling for current Manager backups that contain baseline zero-generation desired-state rows, and adds public restore API proof that invalid recovery metadata content blocks database replacement after replay-safety high-water metadata passes. It is not PostgreSQL WAL/PITR restore, not destructive database replacement, not isolated restore-target proof, and not production DR certification.

## Current Behavior

- Restore replay-safety preflight now permits baseline desired-state snapshots with zero generation/hash when the archive also contains at least one generated zone snapshot, one generated node desired-state snapshot, and complete zone delivery fence epoch/recovery/fencing-token metadata.
- Baseline zero-generation zone and node snapshots remain counted in `RestoreReplaySafetyPreflight` for evidence, but they no longer make a current backup unrehearsable by requiring every snapshot to carry high-water metadata.
- Current Manager stale-replay comparison now blocks on generated desired-state counts, zone delivery fence count, max zone generation, max node desired generation, max zone epoch, max recovery epoch, and max fencing token. It no longer treats additional zero-generation baseline rows as missing replay-safety evidence.
- `POST /api/v1/restores` now has a public-interface regression proving that an archive generated from the current Manager state with valid replay-safety metadata but unredacted `manager/tsig-keys.json` recovery metadata creates a failed dry-run restore job.
- The failed dry-run restore preserves `ReplaySafetyPreflight.status=passed`, reports recovery-metadata warnings, does not leak raw TSIG material in the response, records `restore.rehearsed` failure audit evidence, and keeps the destructive boundary message that database replacement remains blocked.

## Verification

Passed:

- Focused Dockerized replay-safety package regressions:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestRehearseRestoreArchiveAllowsBaselineDesiredStateRows|TestRehearseRestoreArchiveReportsReplaySafetyMetadata' -count=1 -v`
- Focused Dockerized public restore API regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestRestoreCreateFailsInvalidRecoveryMetadataPreflight' -count=1 -v`
- Full Dockerized backup package regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1`
- Dockerized Manager backup/restore/support API subset:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackup|TestRestore|TestSupportBundle' -count=1`
- Full Manager regression:
  - `make test-manager`
- Initial static gates:
  - `make fmt-check`
  - `python3 scripts/quality/validate_tracker.py`
- Post-synchronization static and hygiene gates:
  - `make docs-check`
  - `make secret-scan`
  - `git diff --check`
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`

## Reviewed Source

- Baseline source before this slice: `e450257d`
- Pending slice files:
  - `services/manager-api/internal/api/backup.go`
  - `services/manager-api/internal/api/backup_test.go`
  - `services/manager-api/internal/backup/backup.go`
  - `services/manager-api/internal/backup/backup_test.go`

## Remaining Limits

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated destructive restore target or controlled production cutover.
- No Manager collection of Agent local journal bytes.
- No recovery epoch assignment after destructive database restore.
- No post-restore Manager/PowerDNS/independent authoritative reconciliation execution.
- No stale-writer rejection proven after a destructive restored database state.
- No actual forward recovery generation after restore.
- No production backup-custody, audit-custody, TSIG custody, or DNSSEC custody ceremony.

HDNS-B0014 remains In Progress.
