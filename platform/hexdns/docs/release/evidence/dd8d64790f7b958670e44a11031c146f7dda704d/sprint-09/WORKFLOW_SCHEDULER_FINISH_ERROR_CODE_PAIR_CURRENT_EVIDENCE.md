# Workflow Scheduler Finish Error Code Pair Evidence

## Scope

Bounded HDNS-CODEX-M1 Manager workflow scheduler finish-evidence coherence hardening.

Source commit `389c365c5e3e31354d9e06e2aae9cbb1e4128948` makes lower-level workflow scheduler job finishes reject failure evidence that carries an error message without an error code. This keeps direct store callers from persisting ambiguous scheduler failure evidence before clearing active scheduler claims.

## Changed Runtime Truth

- Finish `ErrorCode` and `ErrorMessage` still must be exact bounded non-control UTF-8 text.
- A non-empty finish `ErrorMessage` now requires a non-empty `ErrorCode`.
- Completed finishes remain evidence-free.
- Retry and dead finishes can still carry bounded failure evidence when the evidence includes an error code.
- SeedStore and PostgresStore receive the same behavior through the shared finish validator.

## Verification

- Expected-red focused Dockerized `go test ./internal/api -run TestWorkflowSchedulerStoreRejectsNonExactFinishEvidenceBeforeMutation -count=1 -v` failed before implementation because a retry finish with an error message but no error code succeeded and cleared the active claim.
- Focused Dockerized scheduler finish-evidence regression passed after implementation.
- Adjacent Dockerized workflow scheduler/API subset passed.
- Adjacent Dockerized Manager store subset passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and standalone HexShield candidate checker.
- HexShield candidate checker passed unchanged because this source slice does not alter HexShield candidate material.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and standalone HexShield candidate checker.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go` SHA-256 `74fb1340a4c0f4bdd24963d327e942291ade7ed11ee00860d4098dd857b6257d`
- `services/manager-api/internal/store/workflow_scheduler_owner.go` SHA-256 `bc0d1f8554d1435a652d3d14b1e33cf79f0fc8f6c1fd9f67c79187ae5e1265e3`

## Remaining Boundaries

This is bounded Manager API/store source-test evidence only. It does not prove production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target `HDNS-T0398`, external acceptance, human UAT, release, or GA readiness.
