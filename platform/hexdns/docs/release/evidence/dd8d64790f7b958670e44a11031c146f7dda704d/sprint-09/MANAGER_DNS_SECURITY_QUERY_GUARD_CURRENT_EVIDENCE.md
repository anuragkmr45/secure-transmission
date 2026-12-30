# Manager DNS Security Query Guard Current Evidence

updated_at: 2026-07-30T17:10:00+05:30

## Scope

- Tracker row: `HDNS-S005`
- Source commit: `3dea3aa76ab2c6baa5fb11f443ab1f9d2b7be35f`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/dnssec.go` | `53d5e2309c20466059a1ecefd52279e003a1e2be253af2f371b0a7c4b979ed7c` |
| `services/manager-api/internal/api/dnssec_test.go` | `0befbdb23d510bbd48a56697ce0f1a381ea3dba1a457ccb92de9117eff9754db` |
| `services/manager-api/internal/api/secure_dns.go` | `0e1284928e13bef714ca07366e010d8a742fdeb5ef3ff5175e64a8c9801cd2a3` |
| `services/manager-api/internal/api/secure_dns_test.go` | `a5a2b0fef2a6f05674224aa74fab10b1e9566b7d565272bb5782892c6a5cb575` |

## Behavior

The Manager DNS security POST routes now reject unsupported query parameters
before requiring an `Idempotency-Key` or decoding request bodies. This covers
DNSSEC enable, DNSSEC disable, DNSSEC validation, secure DNS policy creation,
secure DNS listener creation and secure DNS listener validation.

Query-supplied DNSSEC or secure-DNS material now receives
`INVALID_QUERY_PARAMETER`, is not reflected in the response and does not produce
provider calls, DNSSEC status mutation, secure DNS policy/listener/probe
mutation or audit entries. Valid mutation requests still require an idempotency
key and the existing human-principal DNS administration authorization.

## Verification

- Expected-red focused Dockerized Manager API regression failed before the
  handler changes because query-bearing DNSSEC enable, DNSSEC disable, DNSSEC
  validation, secure DNS policy creation, secure DNS listener creation and
  secure DNS listener validation without `Idempotency-Key` returned
  `IDEMPOTENCY_KEY_REQUIRED` instead of `INVALID_QUERY_PARAMETER`.
- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestDNSSECNoBodyActionsRejectUnsupportedQueryBeforeProviderOrStatusMutation|TestSecureDNSMutationsRejectUnsupportedQueryBeforeMutation)$' -count=1 -v`
- Adjacent Dockerized Manager DNSSEC and secure-DNS subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestDNSSEC|TestSecureDNS)' -count=1 -v`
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
  material hashes changed for the four reviewed Manager API files listed above.
- Cleanup audit found no transient repo cache/test artifacts and no
  project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded `HDNS-S005` Manager API source-test hardening only. It does not
prove production DNSSEC signing, DNSSEC key custody, secure-DNS listener
deployment, production PowerDNS/PostgreSQL behavior, production DNS
publication/convergence, production VIP/independent observer evidence,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production or GA
readiness.
