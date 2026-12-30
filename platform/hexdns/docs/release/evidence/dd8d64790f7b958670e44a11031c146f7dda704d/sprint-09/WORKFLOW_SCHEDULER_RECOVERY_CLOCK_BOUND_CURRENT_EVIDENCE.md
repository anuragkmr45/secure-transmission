# Workflow Scheduler Recovery Clock Bound Evidence

## Scope

Bounded HDNS-CODEX-M1 Manager workflow scheduler recovery-clock hardening.

Source commit `0360f01b41ec72bb15a54596af73f35f7407195e` makes lower-level workflow scheduler recovery reject zero or extreme future recovery clocks before durable job mutation. This keeps direct store callers from prematurely recovering active scheduler claims by passing a far-future timestamp.

## Changed Runtime Truth

- Scheduler recovery time must be non-zero.
- Scheduler recovery time must not be later than the current Manager clock plus the maximum scheduler claim lease.
- SeedStore and PostgresStore use the same recovery-clock validator before scanning or mutating durable scheduler jobs.
- Bounded short future recovery times remain supported for expired-claim recovery and deterministic tests.

## Verification

- Expected-red focused Dockerized `go test ./internal/api -run TestWorkflowSchedulerRecoveryRejectsExtremeFutureClockBeforeMutation -count=1 -v` failed before implementation because a 24-hour future recovery clock recovered and cleared the active claim.
- Focused Dockerized scheduler recovery-clock regression passed after implementation.
- Adjacent Dockerized workflow scheduler/API subset passed.
- Adjacent Dockerized Manager store subset passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and standalone HexShield candidate checker.
- HexShield candidate checker passed unchanged because this source slice does not alter HexShield candidate material.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and standalone HexShield candidate checker.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go` SHA-256 `7241dac24f8ce8be1f0d09b42c37dd6879ea82eebe45d66796c8b2b3a8477b60`
- `services/manager-api/internal/store/store.go` SHA-256 `b038853fa7a9bc10f5ad61585c766f9651b60bdbc9ea7d7d0112733d2fb77a55`
- `services/manager-api/internal/store/workflow_scheduler_owner.go` SHA-256 `9c5f4f41edd7665441894e672a9a440e599e3fa92477d981a73e43788ac28b3b`
- `services/manager-api/internal/store/workflow_scheduler_postgres.go` SHA-256 `c1ac4f48db4d17d2db867319f5c2e9aec6b9ee46d0afec4d6357c2260fb1f672`

## Remaining Boundaries

This is bounded Manager API/store source-test evidence only. It does not prove production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target `HDNS-T0398`, external acceptance, human UAT, release, or GA readiness.
