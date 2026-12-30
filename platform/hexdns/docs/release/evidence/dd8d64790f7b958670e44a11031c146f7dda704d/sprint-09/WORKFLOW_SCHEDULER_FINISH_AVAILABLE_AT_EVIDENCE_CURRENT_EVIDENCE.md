# Workflow Scheduler Finish AvailableAt Evidence

Scope: HDNS-CODEX-M1 Manager workflow scheduler store/audit truth-model hardening.

Source commit: `84028587f54775967aa803fda1c6827644d9c31e`

## Behavior

Manager workflow scheduler job finish evidence now preserves durable `available_at` truth. Completed and dead finishes report the current persisted scheduler job `available_at` value in audit/workflow event evidence instead of inventing a Manager-clock timestamp. Retry finishes report the explicit bounded retry `AvailableAt` only when the final durable status remains `retry`; retry finishes promoted to `dead` at max attempts keep the persisted terminal evidence value.

SeedStore and PostgresStore share the same finish `availableAt` selector. PostgresStore now reads the current durable `available_at` while holding the claimed job row lock before updating status and appending audit/workflow events.

## Verification

- Focused Dockerized regression passed: `go test ./internal/store -run TestWorkflowScheduleFinishAvailableAtKeepsTerminalDurableValue -count=1 -v`.
- Adjacent Dockerized Manager store package passed: `go test ./internal/store -count=1`.
- Adjacent Dockerized workflow scheduler API subset passed: `go test ./internal/api -run WorkflowScheduler -count=1`.
- Manager subsystem gate passed: `make test-manager`.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.

## Artifact Hashes

- `services/manager-api/internal/store/store.go`: `0af64694dffd1252fd84f9bc014bb56c23a8dfd80efea198ef2ddb1c625005d2`
- `services/manager-api/internal/store/workflow_scheduler_owner.go`: `a36fdbef08f9cd2151c2a9afa07b4dd76ef6afa27601e534245339e6af3ef530`
- `services/manager-api/internal/store/workflow_scheduler_postgres.go`: `576484c395126bf0174a7ac267b88ac1df3cf921f5eb96a66c3b1dd86e62541e`
- `services/manager-api/internal/store/workflow_scheduler_owner_test.go`: `23202a0fc8eb75badc463659b0972856639aa8393d9142fde84c30e75f5fae4c`

## Remaining Boundaries

This is bounded Manager store/audit evidence only. Production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
