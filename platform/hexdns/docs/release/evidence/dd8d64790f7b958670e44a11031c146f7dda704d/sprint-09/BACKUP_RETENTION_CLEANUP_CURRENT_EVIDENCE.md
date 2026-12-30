---
title: Backup retention cleanup evidence
status: current-worktree evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0014]
---

# Backup Retention Cleanup Evidence

Scope: M4 backup/restore maturity increment for retained backup lifecycle
management. This adds Manager cleanup for backup metadata whose retention window
has expired and removes expired backup archive files only when they are inside
the configured backup directory.

## Current Behavior

- `HEXDNS_BACKUP_CLEANUP_INTERVAL_SECONDS` controls backup cleanup cadence, with
  bounds `60..86400` and default `900`.
- Lab compose profiles expose `HEXDNS_BACKUP_CLEANUP_INTERVAL_SECONDS` next to
  `HEXDNS_BACKUP_RETENTION_DAYS`.
- The Manager starts a backup cleanup worker alongside existing certificate and
  support-bundle cleanup workers.
- SeedStore and PostgreSQL stores atomically transition eligible past-expiry
  backups from `succeeded`, `verified`, or `failed` to `expired` using an
  explicit cutoff.
- Each transitioned backup records a `backup.expired` audit event with
  system-worker actor metadata. SeedStore records before/after values; the
  PostgreSQL transition and audit append occur in the same transaction.
- Pending, running, already-expired, missing-expiry, and malformed-expiry backup
  rows are not modified by cleanup.
- Cleanup removes only the archive and manifest paths returned by the expiry
  transition, and only when each path resolves under the configured backup
  directory and is a regular file or symlink entry.
- Cleanup does not delete backup metadata, restore history, files outside the
  backup directory, directories, sockets, devices, or other non-regular paths.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/cmd/hexdns-manager/main.go` | `c96b4c62d67400f26f82138f363973bffca8c866845f3565c89ae5f9d4aee1a0` |
| `services/manager-api/cmd/hexdns-manager/backup_cleanup.go` | `aa63e75d3b01d4bfbcd66491bbb4129a1f67e93f917e9eed89a86af858d94689` |
| `services/manager-api/cmd/hexdns-manager/backup_cleanup_test.go` | `d66a41835d1cd495448d15e427c4cd143bec1e5b4a5cb006871fb3be57e0bfd1` |
| `services/manager-api/cmd/hexdns-manager/support_bundle_cleanup.go` | `7e76282d7834d98ab36a3b39fa9390a2ac803b7ea81e986573d00468fcddb869` |
| `services/manager-api/internal/config/config.go` | `6bceb3894ca1b8a219718738821b1c41a46a80a9ed4c0fd90a8de32e4994a8f2` |
| `services/manager-api/internal/config/network_readiness_test.go` | `d83b1ca32f13868b9ddfb7b46a5e45c1cc9745cd62becf63ce6b0a8e22e698d1` |
| `services/manager-api/internal/store/backup_postgres.go` | `a9f7e9973ccd16edd92d0025a07de496f230b546e5d9034a602b2e0b5373a186` |
| `services/manager-api/internal/store/backup_seed.go` | `cb4a82606a8bd87b0030081f24a7d39fc2c9e4caeaaece7ebf19d4b76edd098e` |
| `services/manager-api/internal/store/store.go` | `a4bd377257fabb10b9711edea7909883333e2672077e0a7f94bb664b0b16ce70` |
| `services/manager-api/internal/store/backup_expiry_test.go` | `b1cd102be714be7fc6e606cfca50136e53fba7b154ea9a12281c130d33bcb69b` |
| `deploy/lab/docker-compose.yml` | `dd0ba45c9a086410b38898af65880813bf131288f568a5e91ffedd3d10834fe3` |
| `deploy/lab/docker-compose.private.yml` | `cde30308ecc4e928e3ff1370e902a0e0884df33cb675558d7a4d97754a4b9a20` |
| `docs/IMPLEMENTATION_CONTEXT.md` | `3df10428c5e9e1548d7d41ff33e81d85b4c150a96ef49692afd7174a0934b484` |

## Verification

Passed:

- Focused Dockerized cleanup/config/store regressions:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./cmd/hexdns-manager ./internal/store ./internal/config -run 'TestRunBackupCleanup|TestRunSupportBundleCleanup|TestSeedExpireBackupJobs|TestLoadBoundsBackupCleanupInterval' -count=1 -v`
- Full Manager regression:
  - `make test-manager`
- Compose validation:
  - `python3 scripts/quality/check_compose.py`
- Formatting, tracker, docs, secret, diff, and active-index gates:
  - `make fmt-check`
  - `python3 scripts/quality/validate_tracker.py`
  - `make docs-check`
  - `make secret-scan`
  - `git diff --check`
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py`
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
- No production filesystem-pressure or retention-policy UAT run.

HDNS-B0014 remains In Progress.
