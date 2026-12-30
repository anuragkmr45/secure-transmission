# Workflow Scheduler Finish Audit Principal Binding

Scope: HDNS-CODEX-M1 Manager workflow scheduler store audit hardening.

Source commit: `7ca83db25bd76671b419cf68bb1284b00bc335c3`

## Behavior

Manager workflow scheduler lower-level finish calls now reject finish audit events that carry a user principal in `ActorUserID` before durable scheduler job mutation. Scheduler finish audit rows must remain bound to the internal scheduler system actor without also pointing to a human/local/OIDC user principal.

SeedStore and PostgresStore share the same finish-audit validator, so direct lower-level callers cannot clear active `workflow_schedule_jobs` claims while mixing a user principal into otherwise valid internal scheduler finish audit metadata.

## Verification

- Expected-red focused Dockerized regression failed before implementation because a retry finish with scheduler-shaped audit metadata and `ActorUserID` succeeded and cleared the active claim.
- Focused Dockerized regression passed after implementation: `go test ./internal/api -run TestWorkflowSchedulerStoreRejectsContradictoryFinishAuditBeforeMutation -count=1 -v`.
- Adjacent Dockerized workflow scheduler API subset passed: `go test ./internal/api -run WorkflowScheduler -count=1`.
- Adjacent Dockerized Manager store package passed: `go test ./internal/store -count=1`.
- Manager subsystem gate passed: `make test-manager`.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go`: `ee49a75a80bb500aee11bb59a5bf64e8a4b2b9ef86ec08d7f4de1ddbaf30d391`
- `services/manager-api/internal/store/workflow_scheduler_owner.go`: `6885ce3590223776e5d72f8dd94c45089f4b36a4c008494c3fad0a3ef85ca73f`

## Remaining Boundaries

This is bounded Manager store/API source-test evidence only. Production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
