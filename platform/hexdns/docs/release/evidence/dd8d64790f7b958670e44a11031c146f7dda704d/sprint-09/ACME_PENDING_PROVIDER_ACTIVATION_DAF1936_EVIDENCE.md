# ACME pending provider activation — daf1936

Status: bounded implementation evidence; `HDNS-B0011` and `HDNS-B0018` remain
**In Progress**.

## What changed

ACME DNS-01 TXT intent is now staged as a Manager `pending` record before the
external provider mutation. The existing provider fence still performs the
remote operation and exact read-back. Only after that verification succeeds
does the Manager transaction promote the ACME record/RRset to `active`.
Provider dispatch failure or an ambiguous result therefore leaves durable
pending intent and the existing reconciliation fence instead of exposing the
new value as active Manager state. The store transition is restricted to
automation-owned `_acme-challenge` TXT records and is idempotent for an already
active record.

This is a truthful projection boundary, not a distributed transaction: the
provider call remains outside the Manager database transaction, and a failure
after provider success but before Manager activation remains an explicitly
unknown outcome requiring reconciliation.

## Evidence

Evidence:

- `services/manager-api/internal/api/acme_dns01.go`: creates ACME intent with
  `RecordStatusPending`, calls the existing provider read-back path, then
  invokes `activateACMEDNS01Record`; finalization errors are reported as an
  unknown outcome.
- `services/manager-api/internal/store/store.go`: adds the SeedStore
  pending-to-active transition, owner/name/type guard, idempotent active replay,
  and redacted activation audit event.
- `services/manager-api/internal/store/postgres.go`: performs the same guarded
  transition transactionally on the `record_sets` projection after provider
  verification.
- `services/manager-api/internal/api/acme_dns01_test.go`: provider failure now
  asserts that the automation record remains pending; existing replay,
  sibling-preservation, and redaction tests remain covered.
- `services/manager-api/internal/store/zone_provider_mutation_test.go`: tests
  pending activation, active replay, missing records, and rejection of a
  manually owned challenge record.
- `services/manager-api/internal/store/zone_provider_mutation_postgres_integration_test.go`:
  fresh-PostgreSQL pending activation and active replay coverage.
- `scripts/dev/lab-zone-change-set-qa.sh`: includes the PostgreSQL activation
  contract and reports `acme-pending-activation=provider-verified-before-manager-active`.

## Verification at commit `daf1936`

- Dockerized `make test-manager`: all Manager packages passed.
- Focused Dockerized ACME/store tests: passed.
- `make lab-zone-change-set-qa`: passed against fresh PostgreSQL; migration
  031–042, provider fence, change-set concurrency, and pending activation
  passed with zero run-owned resources after cleanup.
- `make fmt-check`: passed.
- `make contract-check-strict`: OpenAPI `191/191`, version `13/13`, Compose
  `11/11`, zero errors.
- `make audit-integrity-smoke`, `make compliance-smoke`, `make identity-smoke`,
  and `make secret-scan`: passed.
- `make test-security`: log-redaction passed, but the aggregate stopped before
  security-hardening because Docker could not create its fixed-subnet network;
  the pre-existing `lab_lab` network owns the overlapping address space.
- `make lab-record-publication-qa`: did not start because the current frontend
  Manager fixture image lacks its local approval record; no publication QA
  result is claimed from that command.

## Remaining boundary

The Manager/provider call is still synchronous, and the ACME lane still lacks a
durable asynchronous outbox, Agent-only writer fencing, independent DNS
observation, forward recovery, and production SecureCommKit/HexShield workload
certificate issuance/renewal/revocation/CA-rollover evidence. `HDNS-B0011`,
`HDNS-B0018`, and product/release/GA readiness remain open.
