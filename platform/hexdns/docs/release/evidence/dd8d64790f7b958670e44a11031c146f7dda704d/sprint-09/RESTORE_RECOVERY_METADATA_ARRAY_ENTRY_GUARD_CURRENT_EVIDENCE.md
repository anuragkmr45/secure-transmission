# Restore Recovery Metadata Array Entry Guard Current Evidence

Scope: M4 backup/restore maturity increment for non-destructive restore rehearsal. This hardens restore archive rehearsal when required audit or DNSSEC recovery metadata artifacts are arrays but contain scalar entries instead of structured objects. It is not PostgreSQL WAL/PITR restore, not destructive database replacement, not audit/DNSSEC custody ceremony proof, and not production DR certification.

## Current Behavior

- `RehearseRestoreArchive` now validates object entries inside present audit and DNSSEC recovery metadata arrays after checksum, manifest artifact, and JSON-shape verification.
- The following recovery metadata artifacts may be empty arrays, but any present entry must be a JSON object:
  - `manager/audit-events.json`
  - `manager/dnssec-status.json`
  - `manager/dnssec-keys.json`
  - `manager/dnssec-trust-anchors.json`
- A backup with complete replay-safety high-water metadata but scalar audit or DNSSEC entries now fails restore rehearsal with a recovery-metadata warning and the destructive boundary message that database replacement remains blocked.
- Empty recovery metadata arrays remain accepted so clean environments without audit/DNSSEC entries do not gain false restore failures.

## Verification

Passed:

- Focused Dockerized restore recovery metadata array-entry regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestRehearseRestoreArchive(ReportsReplaySafetyMetadata|FailsInvalidAgentJournalPolicy|FailsInvalidRecoveryMetadataShape|FailsUnredactedTSIGMetadata|FailsRecoveryMetadataArrayScalarEntry|AcceptsEmptyRecoveryMetadataArrays|AcceptsRedactedTSIGMetadata|FailsIncompleteSigningKeyMetadata|FailsContradictorySigningKeyMetadata|FailsBlockedReplaySafetyMetadata|FailsIncompletePresentReplaySafetyMetadata)|TestPlanRestoreRequiresRecoveryMetadataArtifacts' -count=1 -v`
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

- Baseline source before this slice: `ed34551f`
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
- No production backup-custody, audit-custody, or DNSSEC custody ceremony.

HDNS-B0014 remains In Progress.
