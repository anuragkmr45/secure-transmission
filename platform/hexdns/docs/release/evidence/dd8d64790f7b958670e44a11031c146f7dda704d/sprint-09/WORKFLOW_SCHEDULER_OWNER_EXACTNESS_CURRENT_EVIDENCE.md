# Workflow Scheduler Owner Exactness Evidence

## Scope

Bounded HDNS-CODEX-M1 Manager workflow scheduler claim-owner hardening.

Source commit `b76e21906c176d0ecbb946289d1e355c8f8daf13` makes workflow scheduler worker IDs and store claim owners exact durable identities instead of silently trimming whitespace. Scheduler worker/owner values must now be non-empty, trim-stable, valid UTF-8, control-free, replacement-rune-free, and at most 128 bytes before a due workflow job can be claimed or audited.

## Changed Runtime Truth

- Padded scheduler `WorkerID` configuration is rejected before the scheduler reads or claims jobs.
- Control-bearing and overlong scheduler worker IDs are rejected before scheduler execution.
- SeedStore and PostgresStore claim paths reject non-exact owners before mutating `workflow_schedule_jobs`.
- A rejected padded owner leaves due jobs claimable by a later exact owner.
- Existing valid scheduler worker IDs, claim leases, per-zone ordering, retry, recovery, and run-due behavior remain unchanged.

## Verification

- Expected-red focused Dockerized `go test ./internal/api -run 'TestWorkflowScheduler(ConfigRejectsUnsafeBounds|StoreRejectsNonExactClaimOwnerBeforeMutation)' -count=1 -v` failed before implementation because padded scheduler config was accepted and a padded store owner claimed the due job.
- Focused Dockerized scheduler owner exactness regression passed after implementation.
- Adjacent Dockerized workflow scheduler/API subset passed.
- Adjacent Dockerized Manager store subset passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, and `make contract-check-strict`.
- HexShield candidate checker passed unchanged because this source slice does not alter HexShield candidate material.
- Post-sync gates passed after tracker/evidence/index refresh: focused Dockerized scheduler owner exactness regression, `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and standalone HexShield candidate checker.

## Artifact Hashes

- `services/manager-api/internal/api/workflow_scheduler.go` SHA-256 `8ef7839863e3f09a060b411839c5c455b27b440e9377f42d6e42f9f9bd5d04e2`
- `services/manager-api/internal/api/workflow_scheduler_test.go` SHA-256 `1667c08ce98f634d7663511673a1c731906f9a3812971b89230b94fba3890101`
- `services/manager-api/internal/store/store.go` SHA-256 `9f4cc5bb2ee3ac86274601ef095970dee0e2ba6f293c8130464870b38c5a6d57`
- `services/manager-api/internal/store/workflow_scheduler_postgres.go` SHA-256 `0e9613586ff29063b11d2a3470e18fc6acb3583d6b65e869935ef24d1414f9d6`
- `services/manager-api/internal/store/workflow_scheduler_owner.go` SHA-256 `9edd4f4659b295dc1d40c2d0c78b8467a8c614cf88a2d0083aaf559b41769ac5`

## Remaining Boundaries

This is bounded Manager API/store source-test evidence only. It does not prove production workflow execution, production DNS publication/convergence, production PostgreSQL/PowerDNS/VIP/independent observer behavior, clean-target `HDNS-T0398`, external acceptance, human UAT, release, or GA readiness.
