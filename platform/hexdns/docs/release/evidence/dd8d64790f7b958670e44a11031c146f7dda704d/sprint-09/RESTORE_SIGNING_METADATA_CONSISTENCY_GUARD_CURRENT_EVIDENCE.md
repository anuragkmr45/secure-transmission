# Restore Signing Metadata Consistency Guard Current Evidence

Scope: M4 backup/restore maturity increment for non-destructive restore rehearsal. This hardens restore archive rehearsal when `metadata/signing-key-metadata.json` contains all required fields but the fields contradict each other. It is not PostgreSQL WAL/PITR restore, not destructive database replacement, not signing-key custody ceremony proof, and not production DR certification.

## Current Behavior

- `RehearseRestoreArchive` now validates signing-key metadata consistency after checksum, manifest artifact, JSON-shape, and required-field verification.
- Enabled signing metadata must use `status=active` or `status=overlap_staged`, include `activeKeyId`, and report at least one trusted public key.
- Disabled signing metadata must use `status=disabled`, report zero trusted and overlap keys, and omit `activeKeyId`.
- `overlapKeyCount` must be lower than `trustedPublicKeyCount`.
- `status=active` must have zero overlap keys, and `status=overlap_staged` must include overlap keys.
- Key-count fields must be non-negative JSON integers, not fractional values.
- A backup with complete replay-safety high-water metadata but contradictory signing-key metadata now fails restore rehearsal with a recovery-metadata warning and the destructive boundary message that database replacement remains blocked.

## Verification

Passed:

- Focused Dockerized restore signing metadata consistency regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestRehearseRestoreArchive(ReportsReplaySafetyMetadata|FailsInvalidAgentJournalPolicy|FailsInvalidRecoveryMetadataShape|FailsIncompleteSigningKeyMetadata|FailsContradictorySigningKeyMetadata|FailsBlockedReplaySafetyMetadata|FailsIncompletePresentReplaySafetyMetadata)|TestPlanRestoreRequiresRecoveryMetadataArtifacts' -count=1 -v`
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

- Baseline source before this slice: `3d19e979`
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
- No production backup-custody or signing-key custody ceremony.

HDNS-B0014 remains In Progress.
