# Restore Job Status Progression Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0014, HDNS-S005

Source commit: 913d2a3a6ebd128304bde666814461432efd3f14

Reviewed source file hashes:

- `services/manager-api/internal/store/backup_seed.go`: `0ea26099e964b332f2eb188b73a948f3972e484be9f704e70202225ab42a8b9e`
- `services/manager-api/internal/store/backup_postgres.go`: `486027c95af843d4eab13c14e8764e771d5e5744a676291f6efe704d43c49d49`
- `services/manager-api/internal/store/backup_test.go`: `370138fc0934aa98025de456a58d904eb51b16bb29dade7df620d3ad75b3eb4f`
- `services/manager-api/internal/store/backup_postgres_integration_test.go`: `16b3b2454a1a4211ab848a1df31b750abb1880f4a9551c779156dc020f7c0eca`

## Summary

Restore-job updates now enforce explicit forward status progression before
mutating retained state or appending audit evidence. Seed and Postgres stores
reject `running -> planned`, unknown target statuses, and any terminal/current
status update. The Postgres update also includes the retained current status in
the SQL compare-and-set predicate so concurrent status changes fail closed.

This is bounded Manager restore state-machine hardening. It does not implement
PostgreSQL/WAL PITR restore, destructive isolated restore target execution,
recovery epoch assignment, post-restore Manager/PowerDNS reconciliation,
stale-writer rejection after restored database state, forward recovery
generation, production backup custody, clean-target HDNS-T0398, independent
UAT, release, or GA.

## Expected-Red Proof

Command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestSeedRestoreJobUpdateRejectsBackwardAndUnknownStatusMutation -count=1 -v
```

Result before implementation:

- `TestSeedRestoreJobUpdateRejectsBackwardAndUnknownStatusMutation` failed
  because `UpdateRestoreJob` accepted `running -> planned` and returned `nil`
  instead of `ErrConflict`.

## Verification

Commands passed after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'Test(Seed|Postgres)RestoreJobUpdateRejects(BackwardAndUnknownStatusMutation|TerminalStatusMutation)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -count=1
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(Backup|Restore|BackupRestore).*' -count=1
make test-manager
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
```

The focused Postgres regression skipped locally with
`HEXDNS_POSTGRES_INTEGRATION_URL` unset, while compiling as part of the
Dockerized store package. Cleanup audit found no transient repo cache artifacts
and no project-scoped HexDNS/HexShield/lab/Postgres Docker containers, volumes,
or networks.
