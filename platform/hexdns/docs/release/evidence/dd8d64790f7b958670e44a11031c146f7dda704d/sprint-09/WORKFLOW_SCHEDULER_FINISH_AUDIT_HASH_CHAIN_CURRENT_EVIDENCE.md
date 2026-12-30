# Workflow Scheduler Finish Audit Hash Chain Binding

Scope: HDNS-CODEX-M1 Manager workflow scheduler store audit hardening.

Source commit: `a7430e789eafbef5505d3e89cb1cfb0f23410dbe`

## Behavior

Manager workflow scheduler lower-level finish calls now reject caller-supplied audit hash-chain material before durable scheduler job mutation. Scheduler finish audit events must enter the store with empty `PreviousHash`, `EventHash`, and `HashAlgorithm`, allowing the shared audit append path to bind the row to the current audit chain and configured hash algorithm.

SeedStore and PostgresStore share the same finish-audit validator, so direct lower-level callers cannot clear active `workflow_schedule_jobs` claims while presenting forged or precomputed audit hashes on otherwise valid scheduler finish audit rows.

## Verification

- Expected-red focused Dockerized regression failed before implementation because a retry finish with scheduler-shaped audit metadata and caller-supplied audit hash material succeeded and cleared the active claim.
- Focused Dockerized regression passed after implementation: `go test ./internal/api -run TestWorkflowSchedulerStoreRejectsContradictoryFinishAuditBeforeMutation -count=1 -v`.
- Adjacent Dockerized workflow scheduler API subset passed: `go test ./internal/api -run WorkflowScheduler -count=1`.
- Adjacent Dockerized Manager store package passed: `go test ./internal/store -count=1`.
- Manager subsystem gate passed: `make test-manager`.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go`: `504c3e8adfeb4411fff09eb6a21bae50a313e0759ccb6f08779dff87474ce8c1`
- `services/manager-api/internal/store/workflow_scheduler_owner.go`: `8ed73f6c85e9d1a5f3d70007310092fd49740c927779b2c09ec3a2fae9f651eb`

## Remaining Boundaries

This is bounded Manager store/API source-test evidence only. Production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
