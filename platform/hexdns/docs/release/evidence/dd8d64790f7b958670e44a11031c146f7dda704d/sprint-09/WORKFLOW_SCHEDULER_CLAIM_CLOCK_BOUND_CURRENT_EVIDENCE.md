# Workflow Scheduler Claim Clock Bound Evidence

## Scope

Bounded HDNS-CODEX-M1 Manager workflow scheduler claim-clock hardening.

Source commit `c371f945c2f91ceb3bf7cc7eefc285b38fffd30c` makes lower-level workflow scheduler claims reject zero or extreme future claim clocks before durable job mutation. This keeps direct store callers from prematurely claiming due scheduler jobs by passing a far-future timestamp.

## Changed Runtime Truth

- Scheduler claim time must be non-zero.
- Scheduler claim time must not be later than the current Manager clock plus the maximum scheduler claim lease.
- SeedStore and PostgresStore use the same claim-clock validator before scanning or mutating durable scheduler jobs.
- Bounded short future claim times remain supported for lease-expiry and retry-boundary tests.

## Verification

- Expected-red focused Dockerized `go test ./internal/api -run TestWorkflowSchedulerClaimRejectsExtremeFutureClockBeforeMutation -count=1 -v` failed before implementation because a 24-hour future claim clock claimed and mutated the due job.
- Focused Dockerized scheduler claim-clock regression passed after implementation.
- Adjacent Dockerized workflow scheduler/API subset passed.
- Adjacent Dockerized Manager store subset passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and standalone HexShield candidate checker.
- HexShield candidate checker passed unchanged because this source slice does not alter HexShield candidate material.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and standalone HexShield candidate checker.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go` SHA-256 `921450de7d5c09e40f836c84101ac7c1de9fbe3c1b95c9a9ac4140030353b414`
- `services/manager-api/internal/store/store.go` SHA-256 `b2c0895329af8c7d1bb56d1123eafec38dd7d5c6e9ee483bc25bf0846b1de709`
- `services/manager-api/internal/store/workflow_scheduler_owner.go` SHA-256 `32a5e76e611cfd2066dbe47d61467aa35927e3441247d39769c185e9dedea538`
- `services/manager-api/internal/store/workflow_scheduler_postgres.go` SHA-256 `add3f866cab8fc715c260441528316c58de6c0dc9a46a9590937f3945449da0d`

## Remaining Boundaries

This is bounded Manager API/store source-test evidence only. It does not prove production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target `HDNS-T0398`, external acceptance, human UAT, release, or GA readiness.
