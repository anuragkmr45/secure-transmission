# Backup Restore Support Path ID Guard Current Evidence

updated_at: 2026-07-30T22:55:00+05:30

## Scope

- Tracker rows: `HDNS-CODEX-M4`, `HDNS-B0014`, `HDNS-S005`
- Source commit: `25ca6612190b503c0e4b0e95b5835bdd1f02b63b`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/backup.go` | `c18b7a20d7f651b6dcc4b9193826f7449f3a4ff954414481e776db7734508859` |
| `services/manager-api/internal/api/backup_test.go` | `6b2fa5feb5fc2ccc19463df830195e2d517e6671badff4291513e60c34cdb440` |

## Behavior

Manager backup, restore and support-bundle path-ID routes now reject malformed
path identifiers before store lookup, idempotency-key enforcement, request-body
handling or audit mutation. The guard covers backup detail, backup manifest,
backup download, backup verification, restore detail, restore cancellation,
support-bundle detail, support-bundle manifest and support-bundle download.

Accepted path IDs remain the current generated ID and backup/support number
shape: a non-empty exact identifier up to 128 bytes using only letters, digits,
dot, underscore or hyphen. Encoded slash, comma, whitespace, control-character
and invalid UTF-8 path material now receives
`BACKUP_RESTORE_SUPPORT_ID_INVALID` without reflecting the malformed value,
retained IDs, archive paths, manifest paths, checksums or not-found lookup
results.

## Verification

- Expected-red focused Dockerized Manager API regression failed before the
  handler changes because malformed path-ID reads returned `NOT_FOUND`, while
  malformed backup verification and restore cancellation returned
  `IDEMPOTENCY_KEY_REQUIRED` before path identity validation.
- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestBackupRestoreSupportPathIDsRejectMalformedBeforeLookup$' -count=1 -v`
- Adjacent Dockerized Manager backup/restore/support subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v`
- Manager subsystem regression passes:
  - `make test-manager`
- Source gates before evidence sync passed:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
  - `make tracker-check`
- `make docs-check` failed before this evidence sync only because reviewed
  material hashes changed for the two reviewed Manager API files listed above.

## Limits

This is bounded `HDNS-CODEX-M4` / `HDNS-B0014` / `HDNS-S005` Manager API
source-test hardening only. It does not prove PostgreSQL/WAL PITR restore,
destructive isolated restore target execution, recovery epoch assignment,
post-restore Manager/PowerDNS reconciliation, stale-writer rejection after
restored database state, forward recovery generation, production backup
custody, clean-target `HDNS-T0398`, external acceptance, UAT, release,
production or GA readiness.
