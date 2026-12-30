# Workflow Scheduler Finish Audit Actor Binding

Scope: HDNS-CODEX-M1 Manager workflow scheduler store audit hardening.

Source commit: `0d407798e97d898c266ec2e77e318a761c4394b3`

## Behavior

Manager workflow scheduler lower-level finish calls now require finish audit events to bind to the internal scheduler actor and source before mutation. Scheduler finish audit rows must use actor ID `system`, actor type `system`, actor display name `System`, source IP `internal`, and user agent `HexDNS-Workflow-Scheduler/1`, in addition to the existing scheduler event/action/object/execution and result/error bindings.

SeedStore and PostgresStore share the same finish-audit validator, so direct lower-level callers cannot clear active `workflow_schedule_jobs` claims while presenting human/operator/node/API-token actors as internal scheduler finish events.

## Verification

- Expected-red focused Dockerized regression failed before implementation because a retry finish with scheduler-shaped audit metadata but a human actor succeeded and cleared the active claim.
- Focused Dockerized regression passed after implementation: `go test ./internal/api -run TestWorkflowSchedulerStoreRejectsContradictoryFinishAuditBeforeMutation -count=1 -v`.
- Adjacent Dockerized workflow scheduler API subset passed: `go test ./internal/api -run WorkflowScheduler -count=1`.
- Adjacent Dockerized Manager store package passed: `go test ./internal/store -count=1`.
- Manager subsystem gate passed: `make test-manager`.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go`: `3149d39efe5fa89d61109bcfee343a4af45f64cf15c638fc60a2bcde8728db17`
- `services/manager-api/internal/store/workflow_scheduler_owner.go`: `629bd87fd0f121d542caa6af4d2ab827170756e5288c8a40e454055b5149dca4`

## Remaining Boundaries

This is bounded Manager store/API source-test evidence only. Production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
