# Workflow Scheduler Retry AvailableAt Evidence

## Scope

Bounded HDNS-CODEX-M1 Manager workflow scheduler retry-finish hardening.

Source commit `e944d8dc785ac437351391c77165d21ccaa97c73` makes workflow scheduler retry finishes require an explicit non-zero `AvailableAt` before the durable job claim is cleared. This prevents a lower-level store caller from converting a claimed scheduled job into an immediately claimable retry without preserving the scheduler backoff boundary.

## Changed Runtime Truth

- SeedStore rejects `WorkflowScheduleJobRetry` finishes with zero `AvailableAt` before mutating the claimed job.
- PostgresStore rejects the same invalid retry-finish shape before opening a transaction or updating `workflow_schedule_jobs`.
- The original claim remains active after a rejected retry finish.
- A retry finish with an explicit `AvailableAt` still succeeds and the job is not claimable before that timestamp.
- Completed and dead scheduler finishes retain their existing terminal behavior.

## Verification

- Expected-red focused Dockerized `go test ./internal/api -run 'TestWorkflowSchedulerStoreRejectsRetryWithoutAvailableAtBeforeMutation' -count=1 -v` failed before implementation because a retry finish without `AvailableAt` succeeded.
- Focused Dockerized scheduler retry availability regression passed after implementation.
- Adjacent Dockerized workflow scheduler/API subset passed.
- Adjacent Dockerized Manager store subset passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and standalone HexShield candidate checker.
- HexShield candidate checker passed unchanged because this source slice does not alter HexShield candidate material.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and standalone HexShield candidate checker.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go` SHA-256 `3c652b1c5edf3926ec09b2c387e01daf51c4a9980f4b17a023b7e4ccd932a577`
- `services/manager-api/internal/store/store.go` SHA-256 `811aac9ce5dd14dc82313209f3b7e806c3cb2334a26114f656b6503ad1a3d56f`
- `services/manager-api/internal/store/workflow_scheduler_postgres.go` SHA-256 `9faeb5914cfa63d36a4928117685f6ab6647206f61a24ff6c0473be0571f43c8`
- `services/manager-api/internal/store/workflow_scheduler_owner.go` SHA-256 `be26a1369e3ff5b5ea30f8ca1a855af331cba5987c6a336296a77adcf43119c9`

## Remaining Boundaries

This is bounded Manager API/store source-test evidence only. It does not prove production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target `HDNS-T0398`, external acceptance, human UAT, release, or GA readiness.
