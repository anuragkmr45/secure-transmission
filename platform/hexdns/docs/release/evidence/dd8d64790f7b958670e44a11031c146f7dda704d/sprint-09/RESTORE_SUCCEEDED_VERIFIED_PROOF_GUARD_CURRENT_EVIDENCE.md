# Restore Succeeded Verified Proof Guard Current Evidence

Date: 2026-07-30

Source commit: f064b77031793bf4b217b93d84163bb3dbece1f9

## Scope

This bounded HDNS-B0014/S005 hardening slice makes Manager restore-job
persistence reject `succeeded` dry-run restore results unless the retained
result carries verified rehearsal proof. SeedStore and PostgresStore share the
same lifecycle validator, so direct create/update paths now require a dry-run
rehearsal result with a valid archive checksum, matching verified/total artifact
counts, and replay-safety preflight evidence before a restore job can persist as
`succeeded`.

The guard still accepts the existing truthful baseline rehearsal shape where the
archive and artifacts verify but no positive restore high-water exists yet. It
rejects stale replay-safety proof and high-water-bearing proof unless the
preflight passed with complete zone/node generation and fence metadata.

This is Manager store/API source-test evidence only. It does not claim
PostgreSQL/WAL PITR restore, destructive isolated restore target execution,
recovery epoch assignment, post-restore Manager/PowerDNS reconciliation,
stale-writer rejection after restored database state, forward recovery
generation, production backup custody, clean-target HDNS-T0398, independent UAT,
release, or GA.

## Expected-Red Regression

Command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run '^TestSeedRestoreJobRejectsSucceededWithoutVerifiedRehearsalProof$' -count=1 -v
```

Result before implementation: failed as expected because direct
`CreateRestoreJob` accepted a dry-run `succeeded` result with only
`Rehearsal: true` and no checksum, artifact, or replay-safety proof.

## Verification

Focused store regression after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run '^(TestSeedRestoreJobRejectsSucceededWithoutVerifiedRehearsalProof|TestSeedRestoreJobCanonicalizesResultCompletedAt|TestSeedRestoreJobRejectsTerminalNonRehearsalProof|TestSeedRestoreJobCreateRejectsNonDryRunExecutionState|TestSeedRestoreJobUpdateRejectsTerminalTimestampRewind|TestPostgresRestoreJobCanonicalizesResultCompletedAt)$' -count=1 -v
```

Result: passed. The Postgres integration regression compiled and skipped
because `HEXDNS_POSTGRES_INTEGRATION_URL` was not set.

Focused API restore regression:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestRestoreCreateWhenEnabledRunsArchiveRehearsal|TestRestorePlanReportsBackupSpecificRehearsalStatus|TestRestoreCreateWhenEnabledRehearsesEncryptedArchiveWithConfiguredKey|TestRestoreCancelRejectsMachinePrincipalBeforeMutation|TestBackupRestoreSupportPostEndpointsRejectUnsupportedQueryBeforeMutation|TestRestoreRehearsalMetricsExposeLastSuccess)$' -count=1 -v
```

Result: passed.

Adjacent source tests:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -count=1
make test-manager
```

Result: passed.

Source gates before evidence sync:

```sh
make fmt-check
make tracker-check
make secret-scan
git diff --check
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
make docs-check
```

Result: all passed except `make docs-check`, which failed only on expected
reviewed-hash drift for the three touched restore store files before this
evidence sync.

## Reviewed Source Hashes

```text
ee720ed77ca24e80936d9f29b39d403b2c5782c6425f42bfe75feaaf85fe9a22  services/manager-api/internal/store/backup_seed.go
d84d72b0d10202a6a2151cc56a1875fde7abf60cac50ce37904afa0703cb2f81  services/manager-api/internal/store/backup_test.go
28f44d78b1d240bf7ca04e43cb0a98fb6e398c232a19c48ea54c7bbfee31d18a  services/manager-api/internal/store/backup_postgres_integration_test.go
```

## Cleanup

Post-source cleanup audit found no generated cache/build artifacts and no
project-scoped HexDNS Docker containers, volumes, or networks.

## Remaining Gates

HDNS-B0014 and HDNS-S005 remain In Progress pending PostgreSQL/WAL PITR restore,
destructive isolated restore target execution, recovery epoch assignment,
post-restore Manager/PowerDNS reconciliation, stale-writer rejection after
restored database state, forward recovery generation, production backup custody,
clean-target HDNS-T0398, external acceptance, independent UAT, release, and GA.
