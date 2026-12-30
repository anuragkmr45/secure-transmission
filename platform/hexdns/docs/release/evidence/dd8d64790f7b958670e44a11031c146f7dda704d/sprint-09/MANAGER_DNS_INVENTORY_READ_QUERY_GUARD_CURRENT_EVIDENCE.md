# Manager DNS Inventory Read Query Guard Current Evidence

updated_at: 2026-07-30T21:30:00+05:30

## Scope

- Tracker row: `HDNS-S005`
- Source commit: `da344a29133d6840fc34b3bfe469295c35fdff0a`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/server.go` | `1135ece3b77d80af14a80232cb888933790853ff8907c12ff9679a03eb847f05` |
| `services/manager-api/internal/api/server_test.go` | `e72b6efa4337140543d9a3af08f308642904cbcc6d0546269261f98ff62c7ab5` |

## Behavior

Manager DNS inventory reads now reject unsupported query parameters before
returning zone inventory, zone detail or zone record inventory data. Query
material receives `INVALID_QUERY_PARAMETER`, is not reflected in the response
and cannot cause the read endpoints to disclose zone names, record names or
record values. The dedicated `records/search` endpoint keeps its explicit query
contract for filtered record lookup.

## Verification

- Expected-red focused Dockerized Manager API regression failed with the guard
  temporarily removed because query-bearing `GET /zones`, `GET /zones/{id}` and
  `GET /zones/{id}/records` returned `200` and exposed retained zone/record
  data.
- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestDNSInventoryReadEndpointsReject(UnsupportedQueryBeforeDisclosure|RequestBodies)' -count=1 -v`
- Adjacent Dockerized DNS API subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(ListZonesReturnsSeedZones|DNSInventoryReadEndpointsReject|ProviderReadEndpointsReject|DNSMutationsReject|ProtectedEndpoint|ScopedAPITokenAuthorizesLiveZoneReadButNotMutation|UnknownRoleFailsClosedForLiveZoneAccess|SearchRecords)' -count=1 -v`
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
- Post-evidence-sync gates pass after refreshing reviewed material hashes,
  tracker evidence and active execution index:
  - `make docs-check`
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
  - `make tracker-check`
- Post-source-commit cleanup audit found no transient repo cache/test artifacts
  and no project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded `HDNS-S005` Manager API source-test hardening only. It does not
prove Agent-applied desired state, production DNS publication/convergence,
production PowerDNS/PostgreSQL/VIP or independent observer evidence,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production or GA
readiness.
