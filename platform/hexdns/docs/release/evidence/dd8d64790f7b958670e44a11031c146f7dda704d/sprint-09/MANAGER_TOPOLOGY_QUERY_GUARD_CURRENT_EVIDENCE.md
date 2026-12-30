# Manager Topology Query Guard Current Evidence

updated_at: 2026-08-01T03:26:00+05:30

## Scope

- Tracker row: `HDNS-S005`
- Source commit: `ed9a42a0354017d3d403e8c4f682407275bbaadd`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/topology.go` | `be2584065b6a9583e8cda98b9380e3f8cf441976ceb013c3d645fb2bfdeb921d` |
| `services/manager-api/internal/api/topology_test.go` | `6c0ec3cc8d502f88d1b169673c6d96bd3f0ae8818541d1984725a4f9a7558878` |

Re-reviewed at source `ed9a42a0354017d3d403e8c4f682407275bbaadd`
after observed-state artifact identity, TTL summary and RRset digest backing
validation changed the same topology handler and test files without weakening
unsupported-query mutation guards.

## Behavior

Manager topology, replication, observed-state, failover and TSIG mutation routes
now reject unsupported query parameters before requiring an `Idempotency-Key` or
decoding request bodies. This covers topology site create/update/disable,
topology apply, authoritative cluster creation, resolver pool creation, edge
pool creation, zone replication policy updates, zone and topology replication
checks, observed-state recording, failover event recording, and TSIG key
create/rotate/deprecate/revoke.

Query-supplied topology, replication, observed-state, failover or TSIG material
now receives `INVALID_QUERY_PARAMETER`, is not reflected in the response and
does not create topology inventory, desired-state, replication, observed-state,
failover, TSIG secret or success audit mutations. Valid mutation requests still
require an idempotency key and the existing human-principal authorization.

## Verification

- Expected-red focused Dockerized Manager API regression failed before the
  handler changes because no-idempotency query-bearing topology, replication,
  observed-state, failover and TSIG mutations returned
  `IDEMPOTENCY_KEY_REQUIRED` instead of `INVALID_QUERY_PARAMETER`; query-bearing
  topology apply with an idempotency key was accepted and wrote desired state.
- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestTopologyInventoryMutationsRejectUnsupportedQueryBeforeMutation|TestTopologyOperationalMutationsRejectUnsupportedQueryBeforeMutation|TestTSIGKeyMutationsRejectUnsupportedQueryBeforeSecretMutation)$' -count=1 -v`
- Adjacent Dockerized topology, replication, failover and TSIG subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestTopology|TestTSIG|TestZoneReplication|TestFailover)' -count=1 -v`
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
  material hashes changed for the two reviewed Manager topology API files listed
  above.
- Cleanup audit found no transient repo cache/test artifacts and no
  project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded `HDNS-S005` Manager API source-test hardening only. It does not
prove production topology apply acceptance, production replication execution,
production TSIG custody, production DNS publication/convergence, production
PowerDNS/PostgreSQL/VIP or independent observer evidence, clean-target
`HDNS-T0398`, external acceptance, UAT, release, production or GA readiness.
