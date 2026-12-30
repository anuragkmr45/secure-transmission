# Manager DNS Mutation Query Guard Current Evidence

updated_at: 2026-07-30T16:20:00+05:30

## Scope

- Tracker rows: `HDNS-B0011`, `HDNS-S005`
- Source commit: `c1095c1fd8ae445c806746b68f2658faf130ddcd`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/server.go` | `60cb1959076e3f8a84675fb411275dac56a0a79ea62f8fab260cf65cd77b50be` |
| `services/manager-api/internal/api/server_test.go` | `17b1d4eb2787593940ca35642ac081fd26b04c6e3d727ff998d06cca3633a2b6` |

## Behavior

The Manager core DNS mutation routes now reject unsupported query parameters
before requiring an `Idempotency-Key` or decoding request bodies. This covers
zone create, zone update, zone delete, record create, record update, record
delete and direct DNS apply. DNS plan already used the query-first ordering and
remains covered by the same plan/apply regression.

Query-supplied zone, record or direct-apply material now receives
`INVALID_QUERY_PARAMETER`, is not reflected in the response and does not produce
store mutation, provider plan/apply calls or DNS engine audit entries. Valid
mutation requests still require an idempotency key and the existing human
principal or direct-apply authorization.

## Verification

- Expected-red focused Dockerized Manager API regression failed before the
  handler changes because query-bearing zone/record CRUD mutations and direct
  DNS apply without `Idempotency-Key` returned `IDEMPOTENCY_KEY_REQUIRED`
  instead of `INVALID_QUERY_PARAMETER`.
- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestDNSMutationsRejectUnsupportedQueryBeforeMutation|TestDNSPlanAndApplyRejectUnsupportedQueryBeforeProviderAction)$' -count=1 -v`
- Adjacent Dockerized Manager DNS mutation subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(Test(GenericDNSCRUDMutationsRejectMachinePrincipalBeforeStateChange|DNSMutationsRejectUnsupportedQueryBeforeMutation|DNSPlanAndApplyRejectUnsupportedQueryBeforeProviderAction|ApplyDNSActionReplaysVerifiedZoneMutationWithoutRedispatch|ProviderReadEndpointsRejectUnsupportedQueryBeforeProviderRead|SearchRecordsRejectsAmbiguousQueryBeforeStoreRead|ListChangeRequestsRejectsAmbiguousQueryBeforeStoreRead)|TestZoneChangeSetRejectsUnsupportedQueryBeforeZoneReadOrMutation)$' -count=1 -v`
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

This is bounded `HDNS-B0011` / `HDNS-S005` Manager API source-test hardening
only. It does not prove authoritative DNS publication, Agent-applied desired
state, complete RRset convergence, production PowerDNS/PostgreSQL behavior,
PowerDNS-native writer fencing or production forward recovery, production
VIP/independent observer evidence, clean-target `HDNS-T0398`, external
acceptance, UAT, release, production or GA readiness.
