# Provider Mutation Reconciliation Query Guard Current Evidence

updated_at: 2026-07-30T15:55:00+05:30

## Scope

- Tracker rows: `HDNS-B0011`, `HDNS-S005`
- Source commit: `0dd05c733b7ff39706511e5214fda31fce96b2b6`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/provider_mutation_reconciliation.go` | `401a76678e760f1eecc180f4031daa812612a424729baba9212fb16e9c0f7ce2` |
| `services/manager-api/internal/api/provider_mutation_reconciliation_test.go` | `018e65611f9a7fc28bd0bd6fb8c49fccade293ca77c13ccc5b9aa8702ceef2cf` |

## Behavior

The Manager provider mutation reconciliation POST routes now reject unsupported
query parameters before requiring an `Idempotency-Key` or decoding request
bodies. This covers both reconciliation attempts and operator clear requests.

Query-supplied reason, path or attempt material now receives
`INVALID_QUERY_PARAMETER`, is not reflected in the response and does not produce
provider readback, audit append or state mutation. Valid requests still require
an idempotency key, a human principal and exact provider proof.

## Verification

- Expected-red focused Dockerized Manager API regression failed before the
  handler changes because query-bearing reconcile and clear requests without
  `Idempotency-Key` returned `IDEMPOTENCY_KEY_REQUIRED` instead of
  `INVALID_QUERY_PARAMETER`.
- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestProviderMutationReconciliationRejectsUnsupportedQueryBeforeBodyDecode$' -count=1 -v`
- Adjacent Dockerized Manager provider mutation subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestProviderMutation(Reconciliation|Inventory|PathIdentity|Clear)' -count=1 -v`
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
only. It does not prove production PowerDNS/PostgreSQL behavior,
PowerDNS-native writer fencing or production forward recovery, production
VIP/independent observer evidence, clean-target `HDNS-T0398`, external
acceptance, UAT, release, production or GA readiness.
