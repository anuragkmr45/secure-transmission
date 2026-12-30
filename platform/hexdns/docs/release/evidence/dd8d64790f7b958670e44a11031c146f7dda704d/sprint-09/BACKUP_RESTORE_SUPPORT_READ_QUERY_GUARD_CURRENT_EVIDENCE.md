# Backup Restore Support Read Query Guard Current Evidence

updated_at: 2026-07-30T22:35:00+05:30

## Scope

- Tracker rows: `HDNS-CODEX-M4`, `HDNS-B0014`, `HDNS-S005`
- Source commit: `3e4a9a543b1ea9c72933400bc83e9e2c728d4d73`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/backup.go` | `45436218e033592391779e29633d2c7cc726cc1a2cb54aa395b6e021f505cf12` |
| `services/manager-api/internal/api/backup_test.go` | `96f15fb2109475e78ddf63ec7e142116318313b04959466fab23b74afd48c8e6` |

## Behavior

Manager backup, restore and support-bundle read routes now reject unsupported
query parameters before request-body checks and before retained backup, restore
or support-bundle records are read from the store. This covers backup inventory,
backup detail, backup manifest, backup download, restore inventory, restore
detail, support-bundle inventory, support-bundle detail, support-bundle
manifest and support-bundle download.

Query-bearing reads now receive `INVALID_QUERY_PARAMETER` without reflecting the
query value, retained IDs, archive paths, manifest paths, checksums or manifest
fields. Rejected reads do not append audit events.

## Verification

- Expected-red focused Dockerized Manager API regression failed before the
  handler changes because all ten query-bearing backup, restore and support
  read routes returned `200` and disclosed retained metadata or manifest data.
- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackupRestoreSupport(ReadEndpointsRejectUnsupportedQueryBeforeDisclosure|ReadEndpointsRejectRequestBodies|PostEndpointsRejectUnsupportedQueryBeforeMutation|MutationsRejectQueryBeforeIdempotencyAndBody)' -count=1 -v`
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
- Cleanup audit found no transient repo cache/test artifacts and no
  project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded `HDNS-CODEX-M4` / `HDNS-B0014` / `HDNS-S005` Manager API
source-test hardening only. It does not prove PostgreSQL/WAL PITR restore,
destructive isolated restore target execution, recovery epoch assignment,
post-restore Manager/PowerDNS reconciliation, stale-writer rejection after
restored database state, forward recovery generation, production backup
custody, clean-target `HDNS-T0398`, external acceptance, UAT, release,
production or GA readiness.
