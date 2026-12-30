# Restore Terminal Rehearsal Proof Guard Current Evidence

Date: 2026-07-29

Source commit: `2ec23e02039b70a6e58993a8634bbac82df134e6`

## Scope

This bounded HDNS-B0014/S005 hardening slice prevents restore job persistence
from recording terminal `succeeded` or `failed` restore proof unless the job is a
dry-run rehearsal and the retained `RestoreResult` also says it is a rehearsal.
SeedStore and PostgresStore create/update paths now reject terminal non-dry-run
or non-rehearsal result proof before storing restore state or audit events.

This is Manager store source-test evidence only. It does not claim
PostgreSQL/WAL PITR restore, destructive isolated restore execution, recovery
epoch assignment, post-restore Manager/PowerDNS reconciliation, stale-writer
rejection after restored database state, forward recovery generation, production
backup custody, clean-target HDNS-T0398, independent UAT, release, or GA.

## Expected-Red Regression

Command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestSeedRestoreJobRejectsTerminalNonRehearsalProof' -count=1 -v
```

Result before implementation: failed as expected because terminal non-dry-run
and non-rehearsal success/failure restore proof was accepted by create and
update paths instead of returning `ErrConflict`.

## Verification

Focused regression after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestSeedRestoreJobRejectsTerminalNonRehearsalProof' -count=1 -v
```

Result: passed.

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
make tracker-check
make secret-scan
```

Result: passed. `make docs-check` failed only on reviewed material hash drift for
the four restore-store files updated by this slice before the reviewed hash block
was refreshed.

## Reviewed Source Hashes

```text
b8b6b51b6ac595a5352e80adb1f9f0458b7af8d8ac5da354320e278b801a3f33  services/manager-api/internal/store/backup_seed.go
7c451b70bfb1f677ef402d4fc7e36bb85d69f80c515ce66fa9da4fbc1c4d2666  services/manager-api/internal/store/backup_postgres.go
016e4fb53f043a352926da6474b2005a85a7d5a5de8bf2b3d04aa360537f70c0  services/manager-api/internal/store/backup_test.go
916171b0967373f40a7b754f85258044e058ff4aa8685e2d715ed27a972cc830  services/manager-api/internal/store/backup_postgres_integration_test.go
```

## Cleanup

Post-source cleanup audit found no generated repo temp directories and no
project-scoped HexDNS/HexShield/lab/Manager/PowerDNS/PostgreSQL containers,
volumes, or networks.

## Remaining Gates

HDNS-B0014 and HDNS-S005 remain In Progress pending PostgreSQL/WAL PITR restore,
destructive isolated restore target execution, recovery epoch assignment,
post-restore Manager/PowerDNS reconciliation, stale-writer rejection after
restored database state, forward recovery generation, production backup custody,
clean-target HDNS-T0398, external acceptance, independent UAT, release, and GA.
