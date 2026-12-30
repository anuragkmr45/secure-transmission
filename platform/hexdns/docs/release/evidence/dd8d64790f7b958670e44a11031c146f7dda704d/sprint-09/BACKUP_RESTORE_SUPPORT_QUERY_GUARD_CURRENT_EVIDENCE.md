# Backup Restore Support Query Guard Current Evidence

updated_at: 2026-07-30T15:35:00+05:30

## Scope

- Tracker rows: `HDNS-B0014`, `HDNS-S005`
- Source commit: `5bd6faa178f5b86062fb64012935ce90ea8b4b21`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/backup.go` | `5bcc1e6d83d6ca03f79a18b86fed874d9449ec7a4e9e6dd872d5d48c9ee08148` |
| `services/manager-api/internal/api/backup_test.go` | `b36a62904bf4fa6ce88818fe047c923a0b77e5d20ac2e622c0562b2a5384519d` |

## Behavior

The Manager backup, restore and support mutation routes now reject unsupported
query parameters before requiring an `Idempotency-Key` or decoding request
bodies. This covers backup creation, backup verification, restore creation,
restore cancellation and support bundle creation. Restore planning already used
the query-first ordering and remains covered by the existing query-boundary
regression.

Query-supplied backup, restore or support material now receives
`INVALID_QUERY_PARAMETER`, is not reflected in the response and does not produce
mutation audit or state changes. Valid mutation requests on these routes still
require an idempotency key and the existing human-principal authorization.

## Verification

- Expected-red focused Dockerized Manager API regression failed before the
  handler changes because all five query-bearing mutations without
  `Idempotency-Key` returned `IDEMPOTENCY_KEY_REQUIRED` instead of
  `INVALID_QUERY_PARAMETER`.
- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestBackupRestoreSupportMutationsRejectQueryBeforeIdempotencyAndBody$' -count=1 -v`
- Adjacent Dockerized Manager backup/restore/support subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestBackupRestoreSupportMutationsRejectQueryBeforeIdempotencyAndBody|TestBackupRestoreSupportPostEndpointsRejectUnsupportedQueryBeforeMutation|TestBackupRestoreSupportReadEndpointsRejectRequestBodies|TestBackupRestoreSupportNoPayloadMutationsRejectRequestBodies|TestBackupRestoreMutationsRejectDuplicateJSONFieldsBeforeMutation|TestBackupSupportMutationsRejectMachinePrincipalBeforeStateChange|TestRestoreCancelRejectsMachinePrincipalBeforeMutation|TestRestoreCreateRejectsMachinePrincipalBeforeRestoreJob)$' -count=1 -v`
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
- Cleanup audit found no transient repo cache/test artifacts and no
  project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded `HDNS-B0014` / `HDNS-S005` Manager API source-test hardening
only. It does not prove PostgreSQL/WAL PITR restore, destructive isolated
restore target execution, recovery epoch assignment, post-restore
Manager/PowerDNS reconciliation, stale-writer rejection after restored database
state, forward recovery generation, production backup custody, clean-target
`HDNS-T0398`, external acceptance, UAT, release, production or GA readiness.
