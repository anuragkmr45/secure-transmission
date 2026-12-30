# Workflow Scheduler Claim Stale Clock Bound Evidence

## Scope

Bounded HDNS-CODEX-M1 Manager workflow scheduler claim-clock hardening.

Source commit `ec94697b45c2a04bab4393430eaa25ee4536cfdf` makes lower-level workflow scheduler claims reject extreme stale claim clocks before durable job mutation. This keeps direct store callers from creating claims whose lease is already expired relative to the Manager clock.

## Changed Runtime Truth

- Scheduler operation time must be non-zero.
- Scheduler operation time must not be earlier than the current Manager clock minus the maximum scheduler claim lease.
- Scheduler operation time must not be later than the current Manager clock plus the maximum scheduler claim lease.
- Claim and recovery paths share this bounded operation-clock validator before scanning or mutating durable scheduler jobs.
- Normal current-clock claims and bounded short future recovery remain supported.

## Verification

- Expected-red focused Dockerized `go test ./internal/api -run TestWorkflowSchedulerClaimRejectsExtremePastClockBeforeMutation -count=1 -v` failed before implementation because a 24-hour stale claim clock claimed and mutated the due job.
- Focused Dockerized scheduler stale claim-clock regression passed after implementation.
- Adjacent Dockerized workflow scheduler/API subset passed.
- Adjacent Dockerized Manager store subset passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and standalone HexShield candidate checker.
- HexShield candidate checker passed unchanged because this source slice does not alter HexShield candidate material.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and standalone HexShield candidate checker.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go` SHA-256 `da1ebb60d767e743d1e29df35d516c5e506f8ccee584ef2796075673b44e6ef6`
- `services/manager-api/internal/store/workflow_scheduler_owner.go` SHA-256 `c2f2a6ddb888babb97503310682047557d9e24fef4895acbf57a9fff33ad41ff`
- `services/manager-api/internal/store/store.go` SHA-256 `b2c0895329af8c7d1bb56d1123eafec38dd7d5c6e9ee483bc25bf0846b1de709`
- `services/manager-api/internal/store/workflow_scheduler_postgres.go` SHA-256 `add3f866cab8fc715c260441528316c58de6c0dc9a46a9590937f3945449da0d`

## Remaining Boundaries

This is bounded Manager API/store source-test evidence only. It does not prove production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target `HDNS-T0398`, external acceptance, human UAT, release, or GA readiness.
