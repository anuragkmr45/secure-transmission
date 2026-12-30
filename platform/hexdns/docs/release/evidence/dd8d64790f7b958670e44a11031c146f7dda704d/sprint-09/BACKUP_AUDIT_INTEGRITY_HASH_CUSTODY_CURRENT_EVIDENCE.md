# Backup Audit Integrity Hash Custody Current Evidence

Scope: M4 backup/restore maturity increment for non-destructive backup and restore rehearsal. This preserves audit-chain integrity metadata inside portable Manager backup archives while retaining secret redaction for nested audit payloads. It is not audit signing/checkpointing completion, PostgreSQL WAL/PITR restore, destructive database replacement, or production DR certification.

## Current Behavior

- Backup archive sanitization now preserves audit integrity fields:
  - `eventHash`
  - `previousHash`
  - `hashAlgorithm`
- Other keys that match existing secret markers remain redacted.
- The public backup API regression creates an audit event with a nested sensitive payload, creates a backup through `POST /api/v1/backups`, reads `manager/audit-events.json` from the generated archive, and proves:
  - the audit `eventHash` is retained;
  - the audit `hashAlgorithm` is retained;
  - the raw nested password value is absent;
  - the nested password field is `[REDACTED]`.

## Verification

Passed:

- Focused Dockerized public backup archive regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackupCreateVerifyAndRestoreDisabledByDefault' -count=1 -v`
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

- Baseline source before this slice: `c5f98bd8`
- Pending slice files:
  - `services/manager-api/internal/backup/backup.go`
  - `services/manager-api/internal/api/backup_test.go`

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
