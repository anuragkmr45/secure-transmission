---
title: Backup restore support no-payload mutation guard evidence
status: current-worktree evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0014]
---

# Backup Restore Support No-Payload Mutation Guard Evidence

Scope: M4 backup/restore/support API hardening for mutation endpoints that do
not define a JSON payload. This prevents ignored request bodies from being
mistaken for operator intent or from carrying sensitive markers into
side-effecting backup, restore, or support workflows.

## Current Behavior

- `POST /api/v1/backups/{id}/verify` requires zero body bytes after the
  idempotency-key and unsupported-query checks pass.
- `POST /api/v1/restores/{id}/cancel` requires zero body bytes after the
  idempotency-key and unsupported-query checks pass.
- `POST /api/v1/support-bundles` requires zero body bytes after the
  idempotency-key and unsupported-query checks pass.
- Any supplied byte, including JSON-like payloads, returns
  `REQUEST_BODY_NOT_ALLOWED` before backup verification, restore cancellation,
  support-bundle archive creation, state mutation, file creation, or audit
  append.
- Rejection responses do not echo body markers, backup archive paths, or
  checksums.
- Manager OpenAPI documents the empty-request-body precondition and 400
  response for the affected no-payload mutation routes.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/backup.go` | `ba404e4ab3f74ad40a3982fcc3640c3babfc90f5c514e0004aaea541760cf2a8` |
| `services/manager-api/internal/api/backup_test.go` | `758cf6186768284870a759543659d2a4dff5d1bb0a2d5c9f2e1b214c6470538e` |
| `services/manager-api/openapi/openapi.yaml` | `e34b862fefea28161dcb39bf887092e37f01658864f95b707abf34ea9a91f4fa` |

## Verification

Passed:

- Focused Dockerized public API body-rejection regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackupRestoreSupportNoPayloadMutationsRejectRequestBodies' -count=1 -v`
- Dockerized Manager backup/restore/support API subset:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackup|TestRestore|TestSupportBundle' -count=1`
- Full Manager regression:
  - `make test-manager`
- Active execution index regeneration:
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py`
- Formatting, tracker, docs, secret, diff, and active-index gates:
  - `make fmt-check`
  - `python3 scripts/quality/validate_tracker.py`
  - `make docs-check`
  - `make secret-scan`
  - `git diff --check`
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`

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
