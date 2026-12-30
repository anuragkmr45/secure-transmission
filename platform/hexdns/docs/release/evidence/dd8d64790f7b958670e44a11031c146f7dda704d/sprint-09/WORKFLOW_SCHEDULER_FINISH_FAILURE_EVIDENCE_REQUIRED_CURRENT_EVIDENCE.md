# Workflow Scheduler Finish Failure Evidence Required

Scope: HDNS-CODEX-M1 Manager workflow scheduler store evidence hardening.

Source commit: `2641c96855ec5cd7abc2da28e979124d5e19f379`

## Behavior

Manager workflow scheduler lower-level finish calls now require explicit failure evidence for failure outcomes before durable scheduler job mutation. Retry and dead finishes must carry both a valid `ErrorCode` and a valid `ErrorMessage`; completed finishes still reject error evidence and retry availability.

SeedStore and PostgresStore share the same finish validator, so direct lower-level callers cannot clear active `workflow_schedule_jobs` claims or dead-letter scheduler work without preserving the failure reason that explains the retry/dead outcome.

## Verification

- Expected-red focused Dockerized regression failed before implementation because a retry finish with a future `AvailableAt` but no failure evidence succeeded and cleared the active claim.
- Focused Dockerized regression passed after implementation: `go test ./internal/api -run TestWorkflowSchedulerStoreRejectsNonExactFinishEvidenceBeforeMutation -count=1 -v`.
- Adjacent Dockerized workflow scheduler API subset passed: `go test ./internal/api -run WorkflowScheduler -count=1`.
- Adjacent Dockerized Manager store package passed: `go test ./internal/store -count=1`.
- Manager subsystem gate passed: `make test-manager`.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go`: `87ae5b8b8d58bb9d048cc846bfc0e518783f4ccae3c61b8ce393004c32e63d17`
- `services/manager-api/internal/store/workflow_scheduler_owner.go`: `6148f3494c29ddd6aa96b6827ec26d3bdeede571df80fb6677dec80542897757`

## Remaining Boundaries

This is bounded Manager store/API source-test evidence only. Production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
