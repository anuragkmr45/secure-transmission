# ACME DNS-01 provider-first cleanup evidence

## Scope

Commit `469bc28` corrects the legacy ACME DNS-01 cleanup ordering. The
authoritative provider now receives and verifies the RRset with the targeted
automation value excluded while the Manager record is still active. Only
after that provider fence succeeds does the Manager soft-delete the record.
If the provider outcome is failed or ambiguous, the active Manager record is
retained for reconciliation. If provider verification succeeds but Manager
finalization fails, the API returns `DNS_APPLY_OUTCOME_UNKNOWN` rather than
claiming cleanup succeeded.

Stale cleanup uses the same ordering. Each stale record gets a record-scoped
provider idempotency key so multiple stale values in one RRset cannot be
mistaken for the same post-mutation state after an earlier value is finalized.

## Evidence

- `services/manager-api/internal/api/acme_dns01.go`
  - `acmeDNS01Cleanup`: provider-first deletion and fail-closed Manager
    finalization.
  - `acmeDNS01CleanupStale`: provider-first stale-value deletion with
    record-scoped idempotency.
  - `syncACMEDNS01RRSetExcluding`: constructs the verified provider RRset
    without the value being removed.
- `services/manager-api/internal/api/acme_dns01_test.go`
  - `TestACMEDNS01CleanupProviderFailureRetainsActiveManagerRecord` proves a
    provider cleanup failure does not hide the active Manager record.
  - Existing normal and stale cleanup tests continue to prove sibling/manual
    TXT preservation, idempotency, audit redaction, and stale-value selection.

## Verification at `469bc28`

- `make test-manager`: PASS for all Manager packages.
- Focused ACME cleanup/idempotency/redaction tests: PASS.
- `make lab-zone-change-set-qa`: PASS against fresh PostgreSQL with
  migrations 031–042, ACME pending activation, provider fence/reconciliation,
  and exact cleanup.
- `make fmt-check`: PASS.
- `make contract-check-strict`: PASS (OpenAPI 191/191, version 13/13,
  Compose 11/11; zero errors).

## Boundary and remaining work

This is a bounded ordering correction, not a distributed transaction: a
provider mutation and Manager finalization still commit in separate systems.
The unresolved provider ledger, `DNS_APPLY_OUTCOME_UNKNOWN`, and retry/
reconciliation behavior remain the source of truth after an uncertain result.
Asynchronous ACME outbox processing, Agent-only writer fencing, independent
DNS observation, forward recovery, production/UAT evidence, and the external
SecureCommKit/HexShield workload-certificate issuance/renewal/installation/
revocation/CA-rollover lifecycle remain open under `HDNS-B0011` and
`HDNS-B0018`.

The aggregate security smoke remains environment-blocked when the pre-existing
`lab_lab` Docker network owns the fixed `172.28.53.0/24` subnet. The separate
record-publication QA remains fixture-blocked when the current frontend
Manager fixture has no local approval record. Neither condition was bypassed
or represented as a product pass.
