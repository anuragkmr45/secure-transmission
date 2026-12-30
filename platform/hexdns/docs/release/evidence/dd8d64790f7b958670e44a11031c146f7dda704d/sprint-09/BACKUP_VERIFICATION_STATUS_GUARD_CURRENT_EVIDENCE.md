# Backup Verification Status Guard Current Evidence

Scope: M4 backup/restore maturity increment for backup verification truth. This prevents non-restorable backup states from being reclassified as verified restore candidates by a later checksum verification request. It is not PostgreSQL WAL/PITR restore, destructive restore execution, isolated restore-target promotion, production DR certification, or RTO/RPO acceptance.

## Current Behavior

- `POST /api/v1/backups/{id}/verify` now accepts only backups whose stored status is `succeeded` or `verified`.
- Backups in `pending`, `running`, `failed`, or `expired` states return `BACKUP_NOT_VERIFIABLE` before archive verification or backup status mutation.
- The denial is audited as `backup.verify_denied` with `BACKUP_NOT_VERIFIABLE`.
- SeedStore rejects direct verification updates for non-verifiable backup states with `ErrConflict` before status, verification, or audit mutation.
- The PostgreSQL verification update uses a status predicate, so a raced non-verifiable transition cannot be overwritten before audit append.
- Manager OpenAPI advertises the 409 verification conflict and the succeeded/verified precondition.

## Verification

Passed:

- Focused Dockerized public API regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackupVerifyRejectsNonVerifiableBackupBeforeMutation' -count=1 -v`
- Focused Dockerized store invariant regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestSeedBackupVerificationRejectsNonVerifiableStatusMutation' -count=1 -v`
- Full Dockerized store package regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -count=1`
- Dockerized Manager backup/restore/support API subset:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackup|TestRestore|TestSupportBundle' -count=1`
- Full Manager regression:
  - `make test-manager`

## Remaining Limits

- PostgreSQL integration execution still depends on `HEXDNS_POSTGRES_INTEGRATION_URL`.
- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated destructive restore target or controlled production cutover.
- No Manager collection of Agent local journal bytes.
- No recovery epoch assignment after destructive database restore.
- No post-restore Manager/PowerDNS/independent authoritative reconciliation execution.
- No stale-writer rejection proven after a destructive restored database state.
- No actual forward recovery generation after restore.
- No measured production RTO/RPO or production DR drill.

HDNS-B0014 remains In Progress.
