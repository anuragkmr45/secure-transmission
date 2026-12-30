# Workflow Scheduler Terminal Finish Guard Evidence

## Scope

Bounded HDNS-CODEX-M1 Manager workflow scheduler terminal-finish truth-model hardening.

Source commit `a6d686614fe8c4938f8f48a0e4c26e7413acee6a` makes lower-level workflow scheduler terminal finishes reject contradictory evidence before durable job mutation. This keeps direct store callers from marking a job completed while attaching failure evidence, or marking a job dead while attaching retry availability.

## Changed Runtime Truth

- Completed workflow scheduler finishes must omit `AvailableAt`, `ErrorCode`, and `ErrorMessage`.
- Dead workflow scheduler finishes may carry bounded failure evidence, but must omit retry-only `AvailableAt`.
- Retry workflow scheduler finishes still require explicit future `AvailableAt` and bounded exact error evidence.
- SeedStore and PostgresStore receive the same behavior through the shared finish validator.
- Contradictory terminal finishes fail closed before clearing active claims.

## Verification

- Expected-red focused Dockerized `go test ./internal/api -run TestWorkflowSchedulerStoreRejectsTerminalFinishContradictionsBeforeMutation -count=1 -v` failed before implementation because a completed finish with error evidence succeeded and cleared the active claim.
- Focused Dockerized scheduler terminal-finish regression passed after implementation.
- Adjacent Dockerized workflow scheduler/API subset passed.
- Adjacent Dockerized Manager store subset passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and standalone HexShield candidate checker.
- HexShield candidate checker passed unchanged because this source slice does not alter HexShield candidate material.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and standalone HexShield candidate checker.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go` SHA-256 `da11fe9e093c9c39a0a8fa6e97a25474468f1876f7b59a44118123c0ad41716b`
- `services/manager-api/internal/store/workflow_scheduler_owner.go` SHA-256 `aa4d0be6a106774b941c908e15f2dca9ec5e07fe62df6ef334dd0e75bc9d9040`

## Remaining Boundaries

This is bounded Manager API/store source-test evidence only. It does not prove production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target `HDNS-T0398`, external acceptance, human UAT, release, or GA readiness.
