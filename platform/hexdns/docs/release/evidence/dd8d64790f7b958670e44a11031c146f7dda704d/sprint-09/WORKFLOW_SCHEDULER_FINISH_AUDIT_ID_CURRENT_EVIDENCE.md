# Workflow Scheduler Finish Audit ID Ownership

Scope: HDNS-CODEX-M1 Manager workflow scheduler store audit hardening.

Source commit: `f5d732385d85cb5a20f5a1080aa2d18d902aa252`

## Behavior

Manager workflow scheduler lower-level finish calls now reject finish audit events that carry a caller-supplied audit `ID` before durable scheduler job mutation. Scheduler finish audit row identity remains store-owned: callers must pass an empty event ID so the shared audit append path generates the durable audit row ID.

SeedStore and PostgresStore share the same finish-audit validator, so direct lower-level callers cannot clear active `workflow_schedule_jobs` claims while pinning a forged or preselected audit event ID to otherwise valid internal scheduler finish audit metadata.

## Verification

- Expected-red focused Dockerized regression failed before implementation because a retry finish with scheduler-shaped audit metadata and caller-supplied audit `ID` succeeded and cleared the active claim.
- Focused Dockerized regression passed after implementation: `go test ./internal/api -run TestWorkflowSchedulerStoreRejectsContradictoryFinishAuditBeforeMutation -count=1 -v`.
- Adjacent Dockerized workflow scheduler API subset passed: `go test ./internal/api -run WorkflowScheduler -count=1`.
- Adjacent Dockerized Manager store package passed: `go test ./internal/store -count=1`.
- Manager subsystem gate passed: `make test-manager`.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go`: `bd22b21fd28a2cee919ded3c4dc20262a6ed57b2e97792b1d5f1da4898843a29`
- `services/manager-api/internal/store/workflow_scheduler_owner.go`: `d998457527c085c12855110bfd876ea7fb012459a665b8bc36f23825f72b3324`

## Remaining Boundaries

This is bounded Manager store/API source-test evidence only. Production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
