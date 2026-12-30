# Restore Agent Journal Policy Content Guard Current Evidence

Scope: M4 backup/restore maturity increment for non-destructive restore rehearsal. This hardens restore archive rehearsal when the Agent journal backup-policy artifact is present but semantically empty or malformed. It is not PostgreSQL WAL/PITR restore, not destructive database replacement, not Agent local-journal byte collection, and not production DR certification.

## Current Behavior

- `RehearseRestoreArchive` now reads required recovery metadata artifacts during archive verification instead of relying only on manifest path presence.
- Recovery metadata artifacts must be valid JSON when present in the archive.
- `metadata/agent-journal-backup-policy.json` must be a JSON object that states `managerBackupContainsAgentJournal=false`, includes non-empty policy text, and lists the required node-local Agent artifacts:
  - durable inbox
  - local journal
  - durable fence state
  - last-known-good state
  - enrolled node identity
- A backup with complete replay-safety high-water metadata but an empty Agent journal policy now fails restore rehearsal with a recovery-metadata warning and the destructive boundary message that database replacement remains blocked.
- Existing replay-safety failure classification remains distinct: malformed or incomplete replay-safety artifacts still fail through the replay-safety preflight path.

## Verification

Passed:

- Focused Dockerized restore recovery metadata regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestRehearseRestoreArchive(ReportsReplaySafetyMetadata|FailsInvalidAgentJournalPolicy|FailsBlockedReplaySafetyMetadata|FailsIncompletePresentReplaySafetyMetadata)|TestPlanRestoreRequiresRecoveryMetadataArtifacts' -count=1 -v`
- Full Dockerized backup package regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1`
- Dockerized Manager backup/restore/support API subset:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackup|TestRestore|TestSupportBundle' -count=1`
- Full Manager regression:
  - `make test-manager`
- Static and hygiene gates:
  - `make fmt-check`
  - `python3 scripts/quality/validate_tracker.py`
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make docs-check`
  - `make secret-scan`
  - `git diff --check`

## Reviewed Source

- Current worktree before commit.
- Pending slice files:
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
- No production backup-custody ceremony or independent restore acceptance.

HDNS-B0014 remains In Progress.
