# Workflow Scheduler Finish Audit Projection Ownership

Scope: HDNS-CODEX-M1 Manager workflow scheduler store audit hardening.

Source commit: `7a4282fe0622bb84b16322f94f6f805689eead90`

## Behavior

Manager workflow scheduler lower-level finish calls now reject finish audit events that carry caller-supplied `BeforeValue`, `AfterValue`, or `Diff` before durable scheduler job mutation. Scheduler finish audit projection material must remain store-owned: the store derives the final bounded `AfterValue` for the durable job transition, and direct callers cannot attach misleading pre-mutation or diff payloads to the internal scheduler audit row.

SeedStore and PostgresStore share the same finish-audit validator, so direct lower-level callers cannot clear active `workflow_schedule_jobs` claims while injecting caller-owned audit projection material into otherwise valid internal scheduler finish audit metadata.

## Verification

- Expected-red focused Dockerized regression failed before implementation because a retry finish with scheduler-shaped audit metadata and caller-supplied `BeforeValue`/`Diff` succeeded and cleared the active claim.
- Focused Dockerized regression passed after implementation: `go test ./internal/api -run TestWorkflowSchedulerStoreRejectsContradictoryFinishAuditBeforeMutation -count=1 -v`.
- Adjacent Dockerized workflow scheduler API subset passed: `go test ./internal/api -run WorkflowScheduler -count=1`.
- Adjacent Dockerized Manager store package passed: `go test ./internal/store -count=1`.
- Manager subsystem gate passed: `make test-manager`.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go`: `ebfe7e4fd58f608b1384ddb100179ffc8109e746dc15d3fb38e4bc0712682e8e`
- `services/manager-api/internal/store/workflow_scheduler_owner.go`: `1f8e4382994d4ef677be66cb4e639f0d2eeb7cbe2a0fc0e64ba8fc6e63132b59`

## Remaining Boundaries

This is bounded Manager store/API source-test evidence only. Production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
