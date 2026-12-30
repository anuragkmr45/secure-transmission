# Workflow Zone Identity Mismatch Current Evidence

updated_at: 2026-08-01T02:47:00+05:30

## Scope

- Tracker row: `HDNS-CODEX-M1`
- Source commit: `e3bb74bf8c8be52298fd07664a29e1c5f4f3cb7f`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/workflow/workflow.go` | `1d84a30677c99ebe63c17d5e7b4f24defbe3f5c88b4a4b91f85a60cd25483acb` |
| `services/manager-api/internal/workflow/workflow_test.go` | `00b6afcf041045a960411e3d6b060eb4c19889d83fe405753b9d87ad16fd5e29` |
| `services/manager-api/internal/api/server_test.go` | `f3410416bfbeba085dd2dd4a1d4b0290529791614489324c3f370a946f24c8e0` |

## Behavior

Manager workflow planning now rejects change-request items that provide a
`zoneId` resolving to one zone while also providing a contradictory `zoneName`.
The comparison is case-insensitive, trims surrounding whitespace and tolerates a
trailing root dot before deciding whether the supplied names conflict.

The validation failure uses `ZONE_ID_NAME_MISMATCH` on `zoneName`, so submit and
execute paths fail before any ambiguous zone identity can be approved for
mutation. The API regression also proves the conflicting workflow submit returns
HTTP 400 and does not persist the requested record.

## Verification

- Expected-red focused Dockerized workflow regression failed before
  implementation because a plan with `zoneId=z1` and
  `zoneName=other.internal` remained valid.
- Focused Dockerized workflow regression passes:
  - `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/workflow -run 'TestPlanRejectsContradictoryZoneIdentity|TestDiffCreateUpdateDeleteRecord|TestAggregatePlanMultiItemRiskAndMaxItems' -count=1`
- Adjacent Dockerized API workflow regression passes:
  - `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestWorkflowSubmitRejectsContradictoryZoneIdentity|TestMultiItemWorkflowRejectsDistinctRRsetsBeforeProviderDispatch|TestStaleDiffBlocksExecution' -count=1`
- Manager subsystem regression passes:
  - `make test-manager`
- Source gates before evidence sync passed:
  - `make fmt-check`
  - `git diff --check`
  - `make secret-scan`
  - `make contract-check-strict`
- Post-evidence-sync gates passed after tracker, evidence, reviewed-hash and
  active-index refresh:
  - `make docs-check`
  - `make fmt-check`
  - `git diff --check`
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
  - `make tracker-check`

## Limits

This is bounded Manager workflow source-test evidence only. It does not prove
production DNS publication, runtime authoritative convergence, production
PostgreSQL/PowerDNS/VIP behavior, independent observer evidence, clean-target
`HDNS-T0398`, external acceptance, human UAT, release, production or GA
readiness.
