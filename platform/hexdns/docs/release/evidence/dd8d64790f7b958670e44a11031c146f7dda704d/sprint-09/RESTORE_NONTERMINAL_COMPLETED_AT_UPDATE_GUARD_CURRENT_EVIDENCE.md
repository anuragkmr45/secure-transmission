# Restore Non-Terminal CompletedAt Update Guard Current Evidence

Date: 2026-07-29

Source commit: 700321c949e79202af951144fb87637dc53a3169

## Scope

This bounded HDNS-B0014/S005 hardening slice makes restore job update paths
clear stale completion timestamps when a retained dry-run restore job remains
non-terminal. This covers legacy retained rows whose job-level `completedAt`
or embedded `RestoreResult.completedAt` predates the current create-path
lifecycle validation.

SeedStore now writes the canonical lifecycle `completedAt` value on every
update, including the empty value for planned or running statuses. PostgresStore
sets `restore_jobs.completed_at` to `NULL` for non-terminal update targets and
stores the canonicalized result JSON before returning or auditing retained
state.

This is Manager store source-test evidence only. It does not claim
PostgreSQL/WAL PITR restore, destructive isolated restore execution, recovery
epoch assignment, post-restore Manager/PowerDNS reconciliation, stale-writer
rejection after restored database state, forward recovery generation, production
backup custody, clean-target HDNS-T0398, independent UAT, release, or GA.

## Expected-Red Regression

Command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestSeedRestoreJobUpdateScrubsNonTerminalCompletedAt' -count=1 -v
```

Result before implementation: failed as expected because a legacy planned
dry-run restore row with stale job-level `CompletedAt` updated to running while
preserving the stale job-level completion timestamp.

## Verification

Focused regression after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/store/backup_seed.go services/manager-api/internal/store/backup_postgres.go services/manager-api/internal/store/backup_test.go services/manager-api/internal/store/backup_postgres_integration_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'Test(SeedRestoreJobUpdateScrubsNonTerminalCompletedAt|PostgresRestoreJobUpdateScrubsNonTerminalCompletedAt)' -count=1 -v
```

Result: passed. The Postgres integration regression compiled and skipped because
`HEXDNS_POSTGRES_INTEGRATION_URL` was not set.

Adjacent source tests:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'Test(SeedRestoreJob|PostgresRestoreJob)' -count=1 -v
make test-manager
```

Result: passed. The Postgres integration regressions compiled and skipped
because `HEXDNS_POSTGRES_INTEGRATION_URL` was not set.

Source gates before evidence sync:

```sh
make fmt-check
make docs-check
make tracker-check
make secret-scan
git diff --check
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
```

Result: passed.

## Reviewed Source Hashes

```text
8f69a5f48cfa2eec797151a14544199535cb1ce4e21be03bc0ea35a1ac747726  services/manager-api/internal/store/backup_seed.go
b37f0a533141f741130a32f1ae78415d07947a8d2602c030fa01db278a8da3c7  services/manager-api/internal/store/backup_postgres.go
7c1183246dc16efe01dd8d3b06fe4adc4ff445a8bd38c620c11b62a99df06974  services/manager-api/internal/store/backup_test.go
f1794a4afe1257124cd22e1d0355930582b40bfd23be4e23c89a9154988c6da0  services/manager-api/internal/store/backup_postgres_integration_test.go
```

## Cleanup

Post-source cleanup audit is required after commit.

## Remaining Gates

HDNS-B0014 and HDNS-S005 remain In Progress pending PostgreSQL/WAL PITR restore,
destructive isolated restore target execution, recovery epoch assignment,
post-restore Manager/PowerDNS reconciliation, stale-writer rejection after
restored database state, forward recovery generation, production backup custody,
clean-target HDNS-T0398, external acceptance, independent UAT, release, and GA.
