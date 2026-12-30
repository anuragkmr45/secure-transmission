# Workflow Scheduler Finish Claim Match Evidence

## Scope

Bounded HDNS-CODEX-M1 Manager workflow scheduler finish-claim metadata matching hardening.

Source commit `5c18cf4be393334481448b3eb9bdd412b559a8c0` makes lower-level workflow scheduler job finishes reject claim envelopes whose metadata no longer matches the durable scheduler job row. This keeps direct store callers from clearing active scheduler claims with a valid token but contradictory execution, schedule, or attempt metadata.

## Changed Runtime Truth

- Finish claims must match the persisted job ID, change request ID, optional zone ID, scheduled time, execution key, attempt count, and max attempts.
- SeedStore and PostgresStore perform the same persisted-claim match check after locating the active claimed job and before mutating it.
- Mismatched finish claims fail closed without clearing the active workflow scheduler claim.
- Valid matching finish claims retain the existing completed/retry/dead behavior.

## Verification

- Expected-red focused Dockerized `go test ./internal/api -run TestWorkflowSchedulerStoreRejectsMismatchedFinishClaimBeforeMutation -count=1 -v` failed before implementation because a mismatched attempt value succeeded and cleared the active claim.
- Focused Dockerized scheduler finish-claim match regression passed after implementation.
- Adjacent Dockerized workflow scheduler/API subset passed.
- Adjacent Dockerized Manager store subset passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and standalone HexShield candidate checker.
- HexShield candidate checker passed unchanged because this source slice does not alter HexShield candidate material.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and standalone HexShield candidate checker.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler_test.go` SHA-256 `34494ebd5de9f642d3dda606f48803879107a720ca5a88117274ffa4dbfa549a`
- `services/manager-api/internal/store/store.go` SHA-256 `7f249af172d03310eee61360021e50fc611ab7132a598f1de621aaf705e309b1`
- `services/manager-api/internal/store/workflow_scheduler_owner.go` SHA-256 `7e52654c963fa914b79e29c4301a22baf504cea8677519f285f688becdc5695e`
- `services/manager-api/internal/store/workflow_scheduler_postgres.go` SHA-256 `dc0bb7ceca42f8e6388a6622b3b73287ce67fc0de8d70d5798827de9b3d4d44e`

## Remaining Boundaries

This is bounded Manager API/store source-test evidence only. It does not prove production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target `HDNS-T0398`, external acceptance, human UAT, release, or GA readiness.
