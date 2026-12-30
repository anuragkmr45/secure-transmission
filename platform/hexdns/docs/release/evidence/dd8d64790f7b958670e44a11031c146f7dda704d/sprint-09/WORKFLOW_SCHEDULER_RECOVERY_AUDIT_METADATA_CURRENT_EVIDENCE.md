# Workflow Scheduler Recovery Audit Metadata Binding

Scope: HDNS-CODEX-M1 Manager workflow scheduler store audit hardening.

Source commit: `bcc38b78834f9566e7a8d6d6c0c9fa7c5e115ecd`

## Behavior

Manager workflow scheduler recovery calls now reject recovery audit events that are not bound to the internal scheduler before durable scheduler job recovery mutation. Recovery audit envelopes must carry the scheduler event type, internal system actor, internal source/user agent, scheduler recovery action, empty object ID before per-job derivation, matching correlation/idempotency key, success result, no error evidence, no caller-owned projection fields, and no caller-supplied ID or hash-chain material.

SeedStore and PostgresStore share the same recovery-audit validator, so direct lower-level callers cannot recover expired or diverged `workflow_schedule_jobs` claims while stamping human, test, forged, pre-projected, pre-identified, or prehashed audit metadata onto internal scheduler recovery rows.

## Verification

- Expected-red focused Dockerized regression failed before implementation because recovery with non-scheduler audit metadata succeeded and cleared an expired active claim.
- Focused Dockerized regression passed after implementation: `go test ./internal/api -run TestWorkflowSchedulerRecoveryRejectsNonSchedulerAuditBeforeMutation -count=1 -v`.
- Adjacent Dockerized workflow scheduler API subset passed: `go test ./internal/api -run WorkflowScheduler -count=1`.
- Adjacent Dockerized Manager store package passed: `go test ./internal/store -count=1`.
- Manager subsystem gate passed: `make test-manager`.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go`: `4c12d81d53b2136ed1193abcf288539ff50efba64eaea6b6a7d8acc847b3e8a6`
- `services/manager-api/internal/store/store.go`: `c73686469c410270ce4f9a26d3c90a835f8553ac42c611cd78eb75491a24a71e`
- `services/manager-api/internal/store/workflow_scheduler_owner.go`: `fbd606dd3d00864ae978730cdeac9f3a7b62d1b6c3cab818d0728670fa5af85d`
- `services/manager-api/internal/store/workflow_scheduler_postgres.go`: `f693877562b0a63d6c3a8089aadbffd352148f267dc8e4386680721c48585493`

## Remaining Boundaries

This is bounded Manager store/API source-test evidence only. Production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
