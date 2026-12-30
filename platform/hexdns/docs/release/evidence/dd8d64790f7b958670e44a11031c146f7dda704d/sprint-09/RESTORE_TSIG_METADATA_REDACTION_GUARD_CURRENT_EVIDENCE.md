# Restore TSIG Metadata Redaction Guard Current Evidence

Scope: M4 backup/restore maturity increment for non-destructive restore rehearsal. This hardens restore archive rehearsal when `manager/tsig-keys.json` is present but contains raw TSIG secret material or invalid redaction markers. It is not PostgreSQL WAL/PITR restore, not destructive database replacement, not TSIG custody ceremony proof, and not production DR certification.

## Current Behavior

- `RehearseRestoreArchive` now validates present TSIG recovery metadata after checksum, manifest artifact, and JSON-shape verification.
- `manager/tsig-keys.json` must be a JSON array of objects.
- TSIG entries fail restore rehearsal when:
  - `secret` is present and not `[REDACTED]`
  - `secretPreview` is present and not `[REDACTED]`
  - `secretRedacted` is present but is neither `true` nor `[REDACTED]`
- The emitted backup sanitizer representation remains accepted, including `[REDACTED]` for sensitive TSIG fields.
- A backup with complete replay-safety high-water metadata but unredacted TSIG metadata now fails restore rehearsal with a recovery-metadata warning and the destructive boundary message that database replacement remains blocked.

## Verification

Passed:

- Focused Dockerized restore TSIG redaction regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestRehearseRestoreArchive(ReportsReplaySafetyMetadata|FailsInvalidAgentJournalPolicy|FailsInvalidRecoveryMetadataShape|FailsUnredactedTSIGMetadata|AcceptsRedactedTSIGMetadata|FailsIncompleteSigningKeyMetadata|FailsContradictorySigningKeyMetadata|FailsBlockedReplaySafetyMetadata|FailsIncompletePresentReplaySafetyMetadata)|TestPlanRestoreRequiresRecoveryMetadataArtifacts' -count=1 -v`
- Full Dockerized backup package regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1`
- Dockerized Manager backup/restore/support API subset:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackup|TestRestore|TestSupportBundle' -count=1`
- Full Manager regression:
  - `make test-manager`
- Static and hygiene gates:
  - `make fmt-check`
  - `python3 scripts/quality/validate_tracker.py`
  - `make docs-check`
  - `make secret-scan`
  - `git diff --check`
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`

## Reviewed Source

- Baseline source before this slice: `8cbc7b5f`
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
- No production backup-custody or TSIG custody ceremony.

HDNS-B0014 remains In Progress.
