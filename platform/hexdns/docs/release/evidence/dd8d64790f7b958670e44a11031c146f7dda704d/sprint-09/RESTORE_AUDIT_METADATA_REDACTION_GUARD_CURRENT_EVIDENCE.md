# Restore Audit Metadata Redaction Guard Current Evidence

Scope: M4 backup/restore maturity increment for non-destructive restore rehearsal. This hardens restore archive rehearsal for audit recovery metadata by rejecting malformed archives that carry unredacted sensitive audit fields or sensitive-looking payload strings. It is not audit signing/checkpointing completion, PostgreSQL WAL/PITR restore, destructive database replacement, or production DR certification.

## Current Behavior

- `RehearseRestoreArchive` still accepts `manager/audit-events.json` as a JSON array of audit event objects.
- Audit recovery metadata now fails restore rehearsal when nested event payloads include unredacted sensitive fields such as `password`, `secret`, `token`, `apiToken`, `apiKey`, `credential`, `privateKey`, or `nodeCredential`.
- Redacted sensitive fields with the exact value `[REDACTED]` remain accepted.
- Audit integrity fields such as `eventHash` and `previousHash` remain accepted as public integrity metadata rather than being treated as secrets.
- Sensitive-looking string payloads are rejected if they match the backup sanitizer’s high-confidence sensitive markers.
- Failures are reported as restore recovery-metadata preflight warnings and retain the destructive boundary message that database replacement remains blocked.

## Verification

Passed:

- Focused Dockerized audit recovery metadata regressions:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestRehearseRestoreArchive(FailsSensitiveAuditMetadata|AcceptsRedactedAuditMetadata)' -count=1 -v`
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

- Baseline source before this slice: `2b610048`
- Pending slice files:
  - `services/manager-api/internal/backup/backup.go`
  - `services/manager-api/internal/backup/backup_test.go`

## Remaining Limits

- No audit signing/checkpointing implementation completion.
- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated destructive restore target or controlled production cutover.
- No Manager collection of Agent local journal bytes.
- No recovery epoch assignment after destructive database restore.
- No post-restore Manager/PowerDNS/independent authoritative reconciliation execution.
- No stale-writer rejection proven after a destructive restored database state.
- No actual forward recovery generation after restore.

HDNS-B0014 remains In Progress.
