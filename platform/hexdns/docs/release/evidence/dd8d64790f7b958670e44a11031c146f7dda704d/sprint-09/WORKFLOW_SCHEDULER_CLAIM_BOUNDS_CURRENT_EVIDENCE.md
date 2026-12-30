# Workflow Scheduler Claim Bounds Evidence

## Scope

Bounded HDNS-CODEX-M1 Manager workflow scheduler claim-bound hardening.

Source commit `9b392f22efef9c97db14ad864b616439f97ee42e` makes lower-level workflow scheduler job claims reject unsafe claim bounds before durable job mutation. This keeps direct store callers aligned with the scheduler API limits instead of allowing overlong leases or oversized claim batches.

## Changed Runtime Truth

- SeedStore rejects workflow scheduler claims with lease durations over 15 minutes before mutating due jobs.
- SeedStore rejects workflow scheduler claims with limits over 100 before mutating due jobs.
- PostgresStore now uses the same shared claim-bound validation for owner, lease duration, and limit.
- Valid bounded claims still claim due scheduled jobs.
- Existing retry finish, claim owner, recovery, per-zone ordering, and terminal finish behavior is unchanged.

## Verification

- Expected-red focused Dockerized `go test ./internal/api -run 'TestWorkflowSchedulerStoreRejectsUnsafeClaimBoundsBeforeMutation' -count=1 -v` failed before implementation because an overlong claim lease claimed the due job.
- Focused Dockerized scheduler claim-bound regression passed after implementation.
- Adjacent Dockerized workflow scheduler/API subset passed.
- Adjacent Dockerized Manager store subset passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and standalone HexShield candidate checker.
- HexShield candidate checker passed unchanged because this source slice does not alter HexShield candidate material.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and standalone HexShield candidate checker.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go` SHA-256 `a47fce0be0939e5d1258f909c6974e245faf5fd4973439544dfc28fd92cec3de`
- `services/manager-api/internal/store/workflow_scheduler_owner.go` SHA-256 `dd4aa6e7d4c0a6fa93cb776bf3a05dd6cab3d286ba142b7712833b019be7ccba`
- `services/manager-api/internal/store/store.go` SHA-256 `0bd3c8c2371977f591e2ccc63f8c98b72c9d25e82d86d2ab61fb8d09c340d171`
- `services/manager-api/internal/store/workflow_scheduler_postgres.go` SHA-256 `78997f83543e75bfb080e3b7c0cbe717a61f4ac442d0ddbd4620ffbaac38d131`

## Remaining Boundaries

This is bounded Manager API/store source-test evidence only. It does not prove production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target `HDNS-T0398`, external acceptance, human UAT, release, or GA readiness.
