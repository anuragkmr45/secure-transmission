# Workflow Scheduler Claim Lease Minimum Evidence

## Scope

Bounded HDNS-CODEX-M1 Manager workflow scheduler claim lease minimum hardening.

Source commit `5939617187a8f964a9b7f3e469dd8bc58976d6d1` makes lower-level workflow scheduler job claims reject leases shorter than five seconds before durable job mutation. This keeps direct store callers aligned with the scheduler API claim TTL minimum instead of allowing a caller to create an immediate-expiry lease.

## Changed Runtime Truth

- SeedStore rejects workflow scheduler claims with lease durations shorter than five seconds before mutating due jobs.
- PostgresStore receives the same behavior through the shared claim-bound validator.
- Valid five-second and longer bounded claims still claim due scheduled jobs.
- Existing exact owner, maximum lease, maximum batch, retry finish, recovery, per-zone ordering, and terminal finish behavior is unchanged.

## Verification

- Expected-red focused Dockerized `go test ./internal/api -run 'TestWorkflowSchedulerStoreRejectsUnsafeClaimBoundsBeforeMutation' -count=1 -v` failed before implementation because a one-second claim lease claimed the due job.
- Focused Dockerized scheduler claim-bound regression passed after implementation.
- Adjacent Dockerized workflow scheduler/API subset passed.
- Adjacent Dockerized Manager store subset passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and standalone HexShield candidate checker.
- HexShield candidate checker passed unchanged because this source slice does not alter HexShield candidate material.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and standalone HexShield candidate checker.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go` SHA-256 `974c5bd07ba5f72b2459dc170791a47b8041ffb674d3ae442769710dd0284bc9`
- `services/manager-api/internal/store/workflow_scheduler_owner.go` SHA-256 `9f94cf114ab19c7163d7b962be14b81f0b5917d43788591eae6b224c977e4481`

## Remaining Boundaries

This is bounded Manager API/store source-test evidence only. It does not prove production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target `HDNS-T0398`, external acceptance, human UAT, release, or GA readiness.
