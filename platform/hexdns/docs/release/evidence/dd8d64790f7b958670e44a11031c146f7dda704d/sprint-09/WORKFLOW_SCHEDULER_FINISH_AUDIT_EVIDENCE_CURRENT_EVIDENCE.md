# Workflow Scheduler Finish Audit Evidence

Scope: HDNS-CODEX-M1 Manager workflow scheduler store audit hardening.

Source commit: `b42edccb13a0ee9ab653c187328d2ff1d7cd84a5`

## Behavior

Manager workflow scheduler lower-level finish calls now require audit result and failure evidence to match the durable scheduler finish outcome before mutation. Completed finishes require a success audit result with no audit error fields. Retry and dead finishes require a failure audit result whose `ErrorCode` and `ErrorMessage` exactly match the durable finish evidence.

SeedStore and PostgresStore share the same finish-audit validator, so direct lower-level callers cannot clear active `workflow_schedule_jobs` claims with audit rows that call retry/dead outcomes successful or that record a different failure reason from the durable job state.

## Verification

- Expected-red focused Dockerized regression failed before implementation because a retry finish with durable failure evidence but a success audit event succeeded and cleared the active claim.
- Focused Dockerized regression passed after implementation: `go test ./internal/api -run 'TestWorkflowSchedulerStoreRejects(ContradictoryFinishAudit|NonExactFinishEvidence)BeforeMutation' -count=1 -v`.
- Adjacent Dockerized workflow scheduler API subset passed: `go test ./internal/api -run WorkflowScheduler -count=1`.
- Adjacent Dockerized Manager store package passed: `go test ./internal/store -count=1`.
- Manager subsystem gate passed: `make test-manager`.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go`: `4bcb39fc10d3b1c5651690b0b2123360afd12c448949cf5d161df328814952b2`
- `services/manager-api/internal/store/store.go`: `1c9a26d7cda295be7dc51052c07ef33cacdee668a61191b5e60989a2340fa907`
- `services/manager-api/internal/store/workflow_scheduler_owner.go`: `b234314543eb81b1c954991475cdf1f78f91ea752bdd0e396a98cd367674a272`
- `services/manager-api/internal/store/workflow_scheduler_postgres.go`: `6737f40e2b2486471f0b2e574cf882dc3b51bf42ac730de4c5517353ff815c6e`

## Remaining Boundaries

This is bounded Manager store/API source-test evidence only. Production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
