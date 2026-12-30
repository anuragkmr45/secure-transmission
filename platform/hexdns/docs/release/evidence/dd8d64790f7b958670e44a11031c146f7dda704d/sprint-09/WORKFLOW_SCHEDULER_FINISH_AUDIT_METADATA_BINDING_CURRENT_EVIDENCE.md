# Workflow Scheduler Finish Audit Metadata Binding

Scope: HDNS-CODEX-M1 Manager workflow scheduler store audit hardening.

Source commit: `359ab12f85d73cf529f70dd634d70bdbe4ae7d49`

## Behavior

Manager workflow scheduler lower-level finish calls now require scheduler audit metadata to bind to the durable finish outcome before mutation. Finish audit events must use the scheduler event type, scheduler finish action for the final durable status, `change_request` object type, matching change-request object ID, and the claimed execution key as both correlation ID and idempotency key.

SeedStore and PostgresStore share the same finish-audit validator, so direct lower-level callers cannot clear active `workflow_schedule_jobs` claims with generic test/operator audit rows or audit metadata for a different object/status/execution.

## Verification

- Expected-red focused Dockerized regression failed before implementation because a retry finish with matching failure result/error evidence but non-scheduler audit metadata succeeded and cleared the active claim.
- Focused Dockerized regression passed after implementation: `go test ./internal/api -run TestWorkflowSchedulerStoreRejectsContradictoryFinishAuditBeforeMutation -count=1 -v`.
- Adjacent Dockerized workflow scheduler API subset passed: `go test ./internal/api -run WorkflowScheduler -count=1`.
- Adjacent Dockerized Manager store package passed: `go test ./internal/store -count=1`.
- Manager subsystem gate passed: `make test-manager`.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go`: `9006b6748b2a7e5670edcc150ecbe38d2a69a6af96f1409e30e4e91f36783b8e`
- `services/manager-api/internal/store/store.go`: `d406be2cf758fd82dd3c743f9647b21629b6157adb8fac45a59b56191742af48`
- `services/manager-api/internal/store/workflow_scheduler_owner.go`: `34dd8aef240b5d1a0a3d99e64a9a3025b4413c82a12018f5cf36fc721b84e2e5`
- `services/manager-api/internal/store/workflow_scheduler_postgres.go`: `9c546435793e02005b62e06ab30acaafc72d64773fb3a239d646e6e73a196c87`

## Remaining Boundaries

This is bounded Manager store/API source-test evidence only. Production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
