# Restore Plan Rehearsal Status Current Evidence

Scope: M4 backup/restore maturity increment for restore-plan truth. This makes `POST /api/v1/restores/plan` distinguish a restorable backup archive from a backup that has actually been demonstrated through non-destructive restore rehearsal. It is not PostgreSQL WAL/PITR restore, destructive database replacement, isolated restore-target promotion, production DR certification, or RTO/RPO acceptance.

## Current Behavior

- `RestorePlan` now exposes:
  - `restoreRehearsalRequired`
  - `latestRehearsalStatus`
  - `latestRehearsalJobId`
  - `latestRehearsalCompletedAt`
- The default planner returns `restoreRehearsalRequired=true` and `latestRehearsalStatus=not_rehearsed`, so backup existence is not presented as restore proof.
- `POST /api/v1/restores/plan` enriches the plan with the latest restore rehearsal for the selected backup only.
- The public API regression proves:
  - a fresh backup plan reports `not_rehearsed`;
  - after a successful dry-run restore rehearsal, the same backup plan reports `verified`, the restore job ID, and completion time;
  - a different backup does not inherit another backup's restore proof.
- Restore job responses now also reflect current rehearsal truth in their embedded plans, so `POST /api/v1/restores`, `GET /api/v1/restores/{id}`, and `GET /api/v1/restores` do not return stale stored pre-run `not_rehearsed` plans alongside a successful `RestoreResult`.
- Restore cancellation now rejects terminal succeeded, failed, or already-cancelled restore jobs with `RESTORE_NOT_CANCELLABLE` before status/result mutation, preserving completed rehearsal evidence instead of converting it to cancelled after the fact.
- Restore-job persistence now also refuses terminal job updates with `ErrConflict`; the PostgreSQL path uses a status predicate so a raced terminal transition cannot be overwritten before audit append, and the API maps that raced conflict back to `RESTORE_NOT_CANCELLABLE`.
- Failed dry-run restore rehearsals are reported as `latestRehearsalStatus=failed` in the create response, subsequent restore plans, and restore job get responses, so failed restore proof is not hidden as `not_rehearsed`.

## Verification

Passed:

- Focused Dockerized backup planner regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestPlanRestoreRequiresRecoveryMetadataArtifacts' -count=1 -v`
- Focused Dockerized restore plan API regressions:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestRestorePlan(ExposesDestructiveRecoveryObligations|ReportsBackupSpecificRehearsalStatus)' -count=1 -v`
- Focused Dockerized restore-create/list/get response regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestRestore(CreateWhenEnabledRunsArchiveRehearsal|PlanReportsBackupSpecificRehearsalStatus)' -count=1 -v`
- Focused Dockerized terminal restore-cancel regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestRestoreCreateWhenEnabledRunsArchiveRehearsal' -count=1 -v`
- Focused Dockerized restore-job store invariant regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestSeedRestoreJobUpdateRejectsTerminalStatusMutation' -count=1 -v`
- Focused Dockerized failed restore rehearsal status regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestRestoreCreateFailsInvalidRecoveryMetadataPreflight' -count=1 -v`
- Full Dockerized backup package regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1`
- Dockerized Manager backup/restore/support API subset:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackup|TestRestore|TestSupportBundle' -count=1`
- Full Manager regression:
  - `make test-manager`
- Static and hygiene gates:
  - `make fmt-check`
  - `python3 scripts/quality/validate_tracker.py`
  - `make docs-check`
  - `make secret-scan`
  - `git diff --check`
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`

## Reviewed Source

- Baseline source before plan field slice: `d88fe98b`
- Baseline source before restore-create response reinforcement: `6fc2199b`
- Baseline source before restore list/get response reinforcement: `d5277b40`
- Baseline source before terminal restore-cancel guard: `d682b4df`
- Baseline source before store-level terminal update guard: `41e10039`
- Baseline source before failed-rehearsal response regression: `7ff9e84d`
- Pending slice files:
  - `services/manager-api/internal/models/backup.go`
  - `services/manager-api/internal/backup/backup.go`
  - `services/manager-api/internal/backup/backup_test.go`
  - `services/manager-api/internal/api/backup.go`
  - `services/manager-api/internal/api/backup_test.go`
  - `services/manager-api/internal/store/backup_seed.go`
  - `services/manager-api/internal/store/backup_postgres.go`
  - `services/manager-api/internal/store/backup_test.go`
  - `services/manager-api/openapi/openapi.yaml`

## Remaining Limits

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated destructive restore target or controlled production cutover.
- No Manager collection of Agent local journal bytes.
- No recovery epoch assignment after destructive database restore.
- No post-restore Manager/PowerDNS/independent authoritative reconciliation execution.
- No stale-writer rejection proven after a destructive restored database state.
- No actual forward recovery generation after restore.
- No measured production RTO/RPO or production DR drill.

HDNS-B0014 remains In Progress.
