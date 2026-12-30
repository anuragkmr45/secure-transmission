# Workflow Scheduler Finish Evidence Guard Evidence

## Scope

Bounded HDNS-CODEX-M1 Manager workflow scheduler finish-evidence hardening.

Source commit `e59fc6e83d75b0c8af611e38b55890e656e918f8` makes lower-level workflow scheduler job finishes reject non-exact, control-bearing, or overlong error evidence before durable job mutation. This keeps direct store callers aligned with the scheduler API audit boundary instead of silently trimming or persisting malformed retry/dead-letter evidence.

## Changed Runtime Truth

- SeedStore rejects workflow scheduler finishes whose `ErrorCode` or `ErrorMessage` has boundary whitespace before clearing an active claim.
- SeedStore rejects workflow scheduler finishes whose error evidence contains control characters before clearing an active claim.
- PostgresStore receives the same behavior through the shared finish validator.
- Empty finish evidence remains valid for successful completed jobs.
- Exact retry evidence remains valid, preserves the explicit future `AvailableAt`, and releases the job only at that retry boundary.

## Verification

- Expected-red focused Dockerized `go test ./internal/api -run TestWorkflowSchedulerStoreRejectsNonExactFinishEvidenceBeforeMutation -count=1 -v` failed before implementation because a padded error code was accepted and cleared the active claim.
- Focused Dockerized scheduler finish-evidence regression passed after implementation.
- Adjacent Dockerized workflow scheduler/API subset passed.
- Adjacent Dockerized Manager store subset passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and standalone HexShield candidate checker.
- HexShield candidate checker passed unchanged because this source slice does not alter HexShield candidate material.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and standalone HexShield candidate checker.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go` SHA-256 `4585d0c722b3c2ab981bbd29af8a5d5bba54bbf283f8bc76489a8deca28dfacc`
- `services/manager-api/internal/store/workflow_scheduler_owner.go` SHA-256 `02ec2af478ed533deb384b64c8bc959286822300b6a289188d3a16bd0e153b79`

## Remaining Boundaries

This is bounded Manager API/store source-test evidence only. It does not prove production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target `HDNS-T0398`, external acceptance, human UAT, release, or GA readiness.
