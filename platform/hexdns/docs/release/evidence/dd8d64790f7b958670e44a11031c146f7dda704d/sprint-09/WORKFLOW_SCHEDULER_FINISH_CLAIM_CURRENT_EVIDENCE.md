# Workflow Scheduler Finish Claim Guard Evidence

## Scope

Bounded HDNS-CODEX-M1 Manager workflow scheduler finish-claim guard hardening.

Source commit `095d0e3b92db45abdb4e6ba4e03a9141d1676a50` makes lower-level workflow scheduler job finishes reject malformed claim envelopes before durable job mutation. This keeps direct store callers from clearing active scheduler claims with impossible attempt metadata or non-exact claim identity text.

## Changed Runtime Truth

- Finish claims must carry non-empty exact bounded text for `JobID`, `ChangeRequestID`, `ExecutionKey`, and `ClaimToken`.
- Optional `ZoneID` must be exact bounded text when present.
- `ScheduledFor` must be non-zero.
- Attempt metadata must be internally consistent: `Attempt >= 1`, `MaxAttempts >= 1`, `Attempt <= MaxAttempts`, and `MaxAttempts <= 20`.
- SeedStore and PostgresStore receive the same behavior through the shared claim validator.
- Malformed finish claims fail closed before clearing active workflow scheduler claims.

## Verification

- Expected-red focused Dockerized `go test ./internal/api -run TestWorkflowSchedulerStoreRejectsMalformedFinishClaimBeforeMutation -count=1 -v` failed before implementation because a zero-attempt finish claim succeeded and cleared the active claim.
- Focused Dockerized scheduler finish-claim regression passed after implementation.
- Adjacent Dockerized workflow scheduler/API subset passed.
- Adjacent Dockerized Manager store subset passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and standalone HexShield candidate checker.
- HexShield candidate checker passed unchanged because this source slice does not alter HexShield candidate material.
- Post-sync gates passed after tracker/evidence/index refresh: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and standalone HexShield candidate checker.

## Artifact Hashes

- `services/manager-api/internal/store/store.go` SHA-256 `a6ffc0f2eece4c0db6e1ce24f792b645b0362531f45d26a5c1b9526fcbb5ec65`
- `services/manager-api/internal/store/workflow_scheduler_postgres.go` SHA-256 `289058092136299e6afc9a04546510d92b0502458ade0c55d3b1c6020c5ce89e`
- `services/manager-api/internal/api/workflow_scheduler_test.go` SHA-256 `5c50a3816a20cd786b15bab4cdf02cdb4a10e41ca7ba32a84a1c664c5125470c`
- `services/manager-api/internal/store/workflow_scheduler_owner.go` SHA-256 `f3936cefe5536c6228a12d853f5fa34f05540130e3b0f48e0fc0540b81a637b3`

## Remaining Boundaries

This is bounded Manager API/store source-test evidence only. It does not prove production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target `HDNS-T0398`, external acceptance, human UAT, release, or GA readiness.
