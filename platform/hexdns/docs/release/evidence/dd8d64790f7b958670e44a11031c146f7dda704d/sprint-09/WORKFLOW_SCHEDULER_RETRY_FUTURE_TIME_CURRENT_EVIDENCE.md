# Workflow Scheduler Retry Future Time Evidence

## Scope

Bounded HDNS-CODEX-M1 Manager workflow scheduler retry-time hardening.

Source commit `acfdf99ea30d6a1f572acdf89aef73283f45baa2` makes workflow scheduler retry finishes require an explicit future `AvailableAt` before the durable job claim is cleared. This prevents lower-level store callers from turning a claimed scheduled job into an immediate retry while bypassing the scheduler backoff boundary.

## Changed Runtime Truth

- SeedStore rejects `WorkflowScheduleJobRetry` finishes with zero, present, or past `AvailableAt` before mutating the claimed job.
- PostgresStore applies the same shared retry-finish validation before opening a transaction or updating `workflow_schedule_jobs`.
- Rejected retry finishes leave the active claim in place.
- Retry finishes with an explicit future `AvailableAt` still clear the claim and keep the job unavailable until that timestamp.
- Completed and dead scheduler finishes retain their existing terminal behavior.

## Verification

- Expected-red focused Dockerized `go test ./internal/api -run 'TestWorkflowSchedulerStoreRejectsNonFutureRetryAvailabilityBeforeMutation' -count=1 -v` failed before implementation because a retry finish with past `AvailableAt` succeeded.
- Focused Dockerized scheduler retry future-time regression passed after implementation.
- Adjacent Dockerized workflow scheduler/API subset passed.
- Adjacent Dockerized Manager store subset passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and standalone HexShield candidate checker.
- HexShield candidate checker passed unchanged because this source slice does not alter HexShield candidate material.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and standalone HexShield candidate checker.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go` SHA-256 `44a3b18868bc21022eea50fbc73f08b5af7a2d9e68f5b1598abf68f173bc4a3f`
- `services/manager-api/internal/store/workflow_scheduler_owner.go` SHA-256 `26fb6fed08c21d4d13a8dbb01841546d109bf05a255c796821460a350b97bd4c`

## Remaining Boundaries

This is bounded Manager API/store source-test evidence only. It does not prove production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target `HDNS-T0398`, external acceptance, human UAT, release, or GA readiness.
