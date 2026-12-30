# Workflow Scheduler Retry Availability Bound Evidence

## Scope

Bounded HDNS-CODEX-M1 Manager workflow scheduler retry availability hardening.

Source commit `1ff229aac50bcd297455b672b92525049256e9b8` makes lower-level workflow scheduler retry finishes reject extreme future `AvailableAt` values before durable job mutation. This keeps direct store callers from parking a scheduled workflow job far beyond the scheduler's bounded retry delay.

## Changed Runtime Truth

- Retry finishes must still include explicit non-zero future `AvailableAt`.
- Retry `AvailableAt` must not be later than the current Manager clock plus the scheduler retry cap.
- The retry cap is five minutes, matching `workflowSchedulerBackoff` and `WorkflowSchedulerConfig.RetryBase` maximum behavior.
- SeedStore and PostgresStore share the same finish validator before clearing active scheduler job claims.
- Normal bounded retry delays remain supported.

## Verification

- Expected-red focused Dockerized `go test ./internal/api -run TestWorkflowSchedulerStoreRejectsExtremeFutureRetryAvailabilityBeforeMutation -count=1 -v` failed before implementation because a 24-hour future retry availability was accepted and cleared the active claim.
- Focused Dockerized scheduler retry availability bound regression passed after implementation.
- Adjacent Dockerized workflow scheduler/API subset passed.
- Adjacent Dockerized Manager store subset passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and standalone HexShield candidate checker.
- HexShield candidate checker passed unchanged because this source slice does not alter HexShield candidate material.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and standalone HexShield candidate checker.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go` SHA-256 `21b8bf0a9454232339e387031af7a6898596741c9c5952cfa863ce3e8bb6fd88`
- `services/manager-api/internal/store/workflow_scheduler_owner.go` SHA-256 `8950c17cbcecd3374cc8553ab53137fe8c6f899b4cfcbd24960067bae0036d4d`
- `services/manager-api/internal/store/store.go` SHA-256 `b2c0895329af8c7d1bb56d1123eafec38dd7d5c6e9ee483bc25bf0846b1de709`
- `services/manager-api/internal/store/workflow_scheduler_postgres.go` SHA-256 `add3f866cab8fc715c260441528316c58de6c0dc9a46a9590937f3945449da0d`

## Remaining Boundaries

This is bounded Manager API/store source-test evidence only. It does not prove production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target `HDNS-T0398`, external acceptance, human UAT, release, or GA readiness.
