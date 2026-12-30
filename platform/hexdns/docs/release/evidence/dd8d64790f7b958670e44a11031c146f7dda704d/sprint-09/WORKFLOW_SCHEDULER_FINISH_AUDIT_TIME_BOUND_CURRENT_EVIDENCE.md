# Workflow Scheduler Finish Audit Time Bound

Scope: HDNS-CODEX-M1 Manager workflow scheduler store audit hardening.

Source commit: `e0ff777020e8a81194cc017b59697b1e473ae676`

## Behavior

Manager workflow scheduler lower-level finish calls now reject non-zero finish audit timestamps outside the bounded scheduler operation-time window before durable job mutation. Scheduler finish audit events may still omit `CreatedAt`, allowing the shared audit append path to assign the current trusted store time, but caller-supplied stale or extreme future timestamps no longer clear active `workflow_schedule_jobs` claims.

SeedStore and PostgresStore share the same finish-audit validator, so direct lower-level callers cannot backdate or predate scheduler finish audit rows while using otherwise valid scheduler event/action/object/execution/result/actor metadata.

## Verification

- Expected-red focused Dockerized regression failed before implementation because a retry finish with scheduler-shaped audit metadata and a 24-hour stale `CreatedAt` succeeded and cleared the active claim.
- Focused Dockerized regression passed after implementation: `go test ./internal/api -run TestWorkflowSchedulerStoreRejectsContradictoryFinishAuditBeforeMutation -count=1 -v`.
- Adjacent Dockerized workflow scheduler API subset passed: `go test ./internal/api -run WorkflowScheduler -count=1`.
- Adjacent Dockerized Manager store package passed: `go test ./internal/store -count=1`.
- Manager subsystem gate passed: `make test-manager`.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go`: `67008f7c758cc9ab3df021eaacb5fa53e89e2ab44586dd6f8bd89550295d5011`
- `services/manager-api/internal/store/workflow_scheduler_owner.go`: `bdcbc25ea0f248151f1b7cf00093b1b869263c39b1f02962fc969de3101d9099`

## Remaining Boundaries

This is bounded Manager store/API source-test evidence only. Production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
