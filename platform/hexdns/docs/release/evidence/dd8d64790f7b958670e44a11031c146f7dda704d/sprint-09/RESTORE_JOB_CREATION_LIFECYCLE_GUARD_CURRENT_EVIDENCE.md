# Restore Job Creation Lifecycle Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0014, HDNS-S005

Source commit: d9b655b2ffd3d3dc60410138e5c987172ea5c1e7

Reviewed source file hashes:

- `services/manager-api/internal/api/backup.go`: `71af4cf5577e95f72cb8609454f567d87b772744467f2ef9092767b7bb450461`
- `services/manager-api/internal/api/backup_test.go`: `607799349eb63700e2775a326f4c31f2eec91ec036bff6cb24ec547d184b72b4`
- `services/manager-api/internal/store/backup_seed.go`: `8eab8080fce5eee18fe7392df5664407a28fdf6f36bbeae293494d46cdac575d`
- `services/manager-api/internal/store/backup_postgres.go`: `e183a0f8a984dc9ffd33afcfe443a3f8d49c47bed20ba95101ae216f98eca3c7`
- `services/manager-api/internal/store/backup_test.go`: `e787d2dd7f016673c1a0aa66dc6634c1e668dce167c4c52c68bcf82d67241de7`
- `services/manager-api/internal/store/backup_postgres_integration_test.go`: `097f1be91976772c46574f88391f2718ef9fab7154cae3f1fc962d0a7ccb5fe5`

## Summary

Restore-job creation now rejects invalid initial lifecycle evidence before any
row or audit mutation. Seed and Postgres stores reject unknown initial restore
statuses, non-terminal jobs with completed timestamps, and terminal jobs whose
started/completed timestamps are missing, malformed, or ordered backwards. The
restore API now captures `startedAt` before archive rehearsal begins so terminal
dry-run rehearsal jobs preserve `startedAt <= completedAt`.

This is bounded Manager restore lifecycle hardening. It does not implement
PostgreSQL/WAL PITR restore, destructive isolated restore target execution,
recovery epoch assignment, post-restore Manager/PowerDNS reconciliation,
stale-writer rejection after restored database state, forward recovery
generation, production backup custody, clean-target HDNS-T0398, independent
UAT, release, or GA.

## Expected-Red Proof

Commands:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestSeedRestoreJobCreateRejectsUnknownInitialStatus|TestPostgresRestoreJobCreateRejectsUnknownInitialStatus' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store ./internal/api -run 'TestSeedRestoreJobCreateRejectsTerminalTimestampRewind|TestSeedRestoreJobCreateRejectsUnknownInitialStatus|TestBackupCreateVerifyAndRestoreDisabledByDefault' -count=1 -v
```

Results before implementation:

- `TestSeedRestoreJobCreateRejectsUnknownInitialStatus` failed because
  `CreateRestoreJob` accepted an `operator_override` initial status and
  returned `nil` instead of `ErrConflict`.
- `TestSeedRestoreJobCreateRejectsTerminalTimestampRewind` failed because
  `CreateRestoreJob` accepted a terminal restore job with `completedAt` before
  `startedAt`.

## Verification

Commands passed after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestSeedRestoreJob(CreateRejectsUnknownInitialStatus|CreateRejectsTerminalTimestampRewind|UpdateRejectsTerminalStatusMutation|UpdateRejectsBackwardAndUnknownStatusMutation)|TestPostgresRestoreJob(CreateRejectsUnknownInitialStatus|CreateRejectsTerminalTimestampRewind|UpdateRejectsBackwardAndUnknownStatusMutation)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestRestoreCreateWhenEnabledRunsArchiveRehearsal|TestRestorePlanReportsBackupSpecificRehearsalStatus|TestRestoreCreateRejectsBlockedRecoveryMetadataPlanBeforeRehearsal|TestRestoreCreateRejectsInvalidBackupJobChecksumBeforeRehearsal' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -count=1
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackupCreateVerifyAndRestoreDisabledByDefault|TestRestoreCreateWhenEnabledRunsArchiveRehearsal|TestRestorePlanReportsBackupSpecificRehearsalStatus|TestRestoreCreateRejectsBlockedRecoveryMetadataPlanBeforeRehearsal|TestRestoreCreateRejectsInvalidRecoveryMetadataPreflight|TestRestoreCreateFailsBlockedReplaySafetyPreflight|TestRestoreCreateFailsIncompleteReplaySafetyPreflight|TestRestoreCreateWhenEnabledRehearsesEncryptedArchiveWithConfiguredKey|TestRestoreCreateBlocksStaleBackupReplaySafetyMetadata' -count=1
make test-manager
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
```

The focused Postgres regressions skipped locally with
`HEXDNS_POSTGRES_INTEGRATION_URL` unset, while compiling as part of the
Dockerized store package. Cleanup audit found no transient repo cache artifacts
and no project-scoped HexDNS/HexShield/lab/Postgres containers, volumes, or
networks. A pre-existing generic `postgres:16-alpine` image was left intact.
