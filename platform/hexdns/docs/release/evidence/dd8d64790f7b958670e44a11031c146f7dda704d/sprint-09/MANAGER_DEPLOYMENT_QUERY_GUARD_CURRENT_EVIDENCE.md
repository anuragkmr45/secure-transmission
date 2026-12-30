# Manager Deployment Query Guard Current Evidence

updated_at: 2026-07-30T16:40:00+05:30

## Scope

- Tracker row: `HDNS-S005`
- Source commit: `d2cf8399e16cdef866732bbe45128a362b690d29`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/deployment.go` | `7b69b4b3cbc50de1cce6ae2cf1f8dfd7f413c7d0aaeab7cca2ee16a1fd360ba7` |
| `services/manager-api/internal/api/deployment_test.go` | `753f5e5db59b074c121acb62e8fadab39d2b7695486a20e180a8aa6f2a88f517` |

## Behavior

The Manager deployment POST routes now reject unsupported query parameters
before requiring an `Idempotency-Key` or decoding request bodies. This covers
deployment profile creation, deployment plan creation, plan simulation, plan
acceptance and plan cancellation. Deployment validation already used the
query-first ordering and remains covered by the same regression.

Query-supplied deployment, plan, gate or reason material now receives
`INVALID_QUERY_PARAMETER`, is not reflected in the response and does not produce
deployment profile creation, deployment plan creation, plan status mutation or
deployment audit entries. Valid mutation requests still require an idempotency
key and the existing human-principal deployment authorization.

## Verification

- Expected-red focused Dockerized Manager API regression failed before the
  handler changes because query-bearing deployment profile creation, deployment
  plan creation, plan simulation, plan acceptance and plan cancellation without
  `Idempotency-Key` returned `IDEMPOTENCY_KEY_REQUIRED` instead of
  `INVALID_QUERY_PARAMETER`.
- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestDeploymentPostEndpointsRejectUnsupportedQueryBeforeMutation$' -count=1 -v`
- Adjacent Dockerized Manager deployment subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestDeployment' -count=1 -v`
- Manager subsystem regression passes:
  - `make test-manager`
- Source gates before evidence sync passed:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
  - `make tracker-check`
- `make docs-check` failed before this evidence sync only because reviewed
  material hashes changed for the two reviewed Manager API files listed above.
- Cleanup audit found no transient repo cache/test artifacts and no
  project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded `HDNS-S005` Manager API source-test hardening only. It does not
prove production deployment execution, production topology apply acceptance,
production DNS publication/convergence, production PowerDNS/PostgreSQL behavior,
production VIP/independent observer evidence, clean-target `HDNS-T0398`,
external acceptance, UAT, release, production or GA readiness.
