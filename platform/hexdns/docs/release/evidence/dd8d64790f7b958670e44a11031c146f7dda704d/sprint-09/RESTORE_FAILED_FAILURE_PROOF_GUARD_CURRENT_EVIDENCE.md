# Restore Failed Failure Proof Guard Current Evidence

Date: 2026-07-30

Source commit: 8e80d140480dedd28b52a577f564c06723a0353e

## Scope

This bounded HDNS-B0014/S005 hardening slice makes Manager restore-job
persistence reject terminal `failed` dry-run restore results unless the retained
result includes concrete failure evidence. SeedStore and PostgresStore share the
same terminal restore validator, so direct create/update paths now require
`Rehearsal: true`, a non-empty failure message, and at least one evidence signal:
warnings, replay-safety preflight status, or partial artifact-verification
progress.

This complements the succeeded-result proof guard and prevents a direct store
caller from manufacturing a failed restore job with no diagnostic basis before
state or audit mutation.

This is Manager store/API source-test evidence only. It does not claim
PostgreSQL/WAL PITR restore, destructive isolated restore target execution,
recovery epoch assignment, post-restore Manager/PowerDNS reconciliation,
stale-writer rejection after restored database state, forward recovery
generation, production backup custody, clean-target HDNS-T0398, independent UAT,
release, or GA.

## Expected-Red Regression

Command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run '^TestSeedRestoreJobRejectsFailedWithoutFailureEvidence$' -count=1 -v
```

Result before implementation: failed as expected because direct
`CreateRestoreJob` accepted a dry-run `failed` result with only `Rehearsal: true`
and no failure message, warnings, replay-safety evidence, or artifact-progress
evidence.

## Verification

Focused store regression after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run '^(TestSeedRestoreJobRejectsFailedWithoutFailureEvidence|TestSeedRestoreJobRejectsSucceededWithoutVerifiedRehearsalProof|TestSeedRestoreJobRejectsTerminalNonRehearsalProof|TestSeedRestoreJobRejectsMismatchedResultStatusMutation|TestSeedRestoreJobCanonicalizesResultCompletedAt|TestPostgresRestoreJobCanonicalizesResultCompletedAt)$' -count=1 -v
```

Result: passed. The Postgres integration regression compiled and skipped
because `HEXDNS_POSTGRES_INTEGRATION_URL` was not set.

Focused API failed-rehearsal regressions:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestRestoreCreateFailsBlockedReplaySafetyPreflight|TestRestoreCreateFailsInvalidRecoveryMetadataPreflight)$' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestRestoreCreateFailsIncompleteReplaySafetyPreflight|TestRestoreCreateBlocksStaleBackupReplayAgainstCurrentDesiredState|TestRestoreCreateRejectsBlockedRecoveryMetadataPlanBeforeRehearsal)$' -count=1 -v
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
reviewed-hash drift for the two touched restore store files before this evidence
sync.

## Reviewed Source Hashes

```text
998124674c8c88b8f3fc53ef35a25808a77326c14eacaab62281393b200ce948  services/manager-api/internal/store/backup_seed.go
bb40b2929c6cf476d7c6a38fda0466a344ba48e69da889fdeb8f5fd6490759a5  services/manager-api/internal/store/backup_test.go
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
