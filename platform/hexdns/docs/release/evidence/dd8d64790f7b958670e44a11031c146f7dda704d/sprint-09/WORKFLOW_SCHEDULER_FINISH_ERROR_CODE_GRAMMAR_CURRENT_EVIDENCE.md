# Workflow Scheduler Finish Error-Code Grammar

Scope: HDNS-CODEX-M1 Manager workflow scheduler store evidence hardening.

Source commit: `a4d6916d81738ded71d29e111045308cc40fc1ae`

## Behavior

Manager workflow scheduler finish `ErrorCode` values now use the same machine-readable grammar expected by other durable control-plane failure evidence: exact uppercase ASCII letters, digits, and underscores, bounded to 128 bytes. Empty error codes remain allowed only where the existing finish truth model allows them, such as completed finishes or error-free retry evidence. Padded, lowercase, punctuation-bearing, control-bearing, replacement-rune, invalid UTF-8, or overlong finish error codes fail closed before durable scheduler job mutation.

SeedStore and PostgresStore share the same finish validator, so direct lower-level callers cannot persist ambiguous scheduler failure codes or clear active claims with non-canonical evidence.

## Verification

- Expected-red focused Dockerized regression failed before implementation because lowercase `scheduler_read_failed` was accepted and cleared the active claim.
- Focused Dockerized regression passed after implementation: `go test ./internal/api -run TestWorkflowSchedulerStoreRejectsNonExactFinishEvidenceBeforeMutation -count=1 -v`.
- Adjacent Dockerized workflow scheduler API subset passed: `go test ./internal/api -run WorkflowScheduler -count=1`.
- Adjacent Dockerized Manager store package passed: `go test ./internal/store -count=1`.
- Manager subsystem gate passed: `make test-manager`.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go`: `ab447cdd2b9dcb06a8dd564418871528d40c55db0a115ec80ff9f5a35716043f`
- `services/manager-api/internal/store/workflow_scheduler_owner.go`: `d63294c033d614d458f8317a6d60e714efeafea2ec021e099f392646bd2dadda`

## Remaining Boundaries

This is bounded Manager store/API source-test evidence only. Production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
