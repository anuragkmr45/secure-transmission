# Restore Recovery Metadata Shape Guard Current Evidence

Scope: M4 backup/restore maturity increment for non-destructive restore rehearsal. This hardens restore archive rehearsal when required recovery metadata artifacts are syntactically valid JSON but have the wrong top-level shape. It is not PostgreSQL WAL/PITR restore, not destructive database replacement, not Agent local-journal byte collection, and not production DR certification.

## Current Behavior

- `RehearseRestoreArchive` now validates the JSON shape of present restore recovery metadata artifacts after checksum and manifest artifact verification.
- Required collection artifacts must be JSON arrays:
  - `manager/audit-events.json`
  - `manager/tsig-keys.json`
  - `manager/dnssec-status.json`
  - `manager/dnssec-keys.json`
  - `manager/dnssec-trust-anchors.json`
- Required metadata object artifacts must be JSON objects:
  - `metadata/signing-key-metadata.json`
  - `metadata/agent-journal-backup-policy.json`
- A backup with complete replay-safety high-water metadata but scalar audit metadata or array-shaped signing metadata now fails restore rehearsal with a recovery-metadata warning and the destructive boundary message that database replacement remains blocked.
- The earlier Agent journal policy semantic checks remain in place after object-shape validation.

## Verification

Passed:

- Focused Dockerized restore recovery metadata shape regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestRehearseRestoreArchive(ReportsReplaySafetyMetadata|FailsInvalidAgentJournalPolicy|FailsInvalidRecoveryMetadataShape|FailsBlockedReplaySafetyMetadata|FailsIncompletePresentReplaySafetyMetadata)|TestPlanRestoreRequiresRecoveryMetadataArtifacts' -count=1 -v`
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

- Baseline source before this slice: `e2c12026`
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
