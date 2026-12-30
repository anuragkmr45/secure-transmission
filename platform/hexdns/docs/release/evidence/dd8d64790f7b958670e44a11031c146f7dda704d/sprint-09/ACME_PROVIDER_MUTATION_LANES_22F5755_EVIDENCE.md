# ACME provider-mutation ownership lanes — 22f5755

Status: bounded implementation evidence; `HDNS-B0018` remains **In Progress**.

## What changed

The Manager provider-mutation ledger now persists an explicit `lane` for every
compatibility-provider attempt. New mutations default to `human`; DNSSEC uses
`dnssec`; the ACME DNS-01 path uses `acme_dns01`; rows that predate this
migration are conservatively backfilled as `legacy` unless their operation is
unambiguously DNSSEC. The lane is included in idempotency matching, in-memory
and PostgreSQL reads/writes, and redacted audit before/after metadata.

This prevents a restart or reconciliation consumer from treating temporary
`_acme-challenge` TXT publication as ordinary human DNS administration or as
application certificate issuance. It does not create an asynchronous ACME
outbox, Agent inbox/fence, independent authoritative observer, or workload
certificate lifecycle.

## Evidence

Evidence:

- `services/manager-api/migrations/042_zone_provider_mutation_lanes.sql`: adds
  the non-null lane with a constrained enum, conservative legacy backfill, and
  lane/created index.
- `services/manager-api/internal/store/zone_provider_mutation.go`: lane
  constants, defaulting/validation, idempotency matching, and redacted audit
  projection.
- `services/manager-api/internal/store/zone_provider_mutation_postgres.go`:
  lane is selected, inserted, returned, and scanned in every ledger transition.
- `services/manager-api/internal/api/server.go`: ACME reason selects the
  `acme_dns01` lane; other compatibility record/zone mutations select
  `human`.
- `services/manager-api/internal/api/dnssec_provider_fence.go`: DNSSEC
  mutations select the `dnssec` lane.
- `services/manager-api/internal/api/acme_dns01_test.go` and
  `services/manager-api/internal/store/zone_provider_mutation_test.go`:
  exact ACME replay/lane and invalid/cross-lane matching coverage.
- `services/manager-api/internal/store/zone_change_set_postgres_integration_test.go`:
  populated legacy upgrade expects migration 042 and verifies historical rows
  are marked `legacy`.
- `scripts/dev/lab-zone-change-set-qa.sh`: reports the current 031–042
  migration span.

## Verification

Verified from current commit `22f5755`:

- Dockerized `make test-manager`: pass for all Manager packages.
- Dockerized `make fmt-check`: pass.
- `make contract-check-strict`: OpenAPI `191/191`, version `13/13`, and all
  11 Compose profiles rendered with zero errors.
- `make lab-zone-change-set-qa`: pass against fresh PostgreSQL; populated
  legacy upgrade and provider-fence suites pass, with zero run-owned resources
  after cleanup.
- `make audit-integrity-smoke`, `make compliance-smoke`,
  `make identity-smoke`, and `make secret-scan`: pass.
- `make test-security`: **not fully runnable in this environment** because
  `security-hardening-smoke` could not create its fixed-subnet network while
  the pre-existing `lab_lab` network owned the address space. The failure is a
  Docker environment precondition; it is not evidence that the lane code failed.

## Remaining boundary

The durable lane is an ownership/readability hardening slice. ACME still
dispatches synchronously through the existing Manager provider path. A complete
separated machine lane still requires durable asynchronous generation/outbox,
Agent-only writer fencing, independent DNS observation, atomic failure
recovery/forward reconciliation, and independent/UAT/production evidence.
Application/workload certificate issuance, installation, renewal, revocation,
and CA rollover remain owned by approved site PKI or SecureCommKit/HexShield;
HexDNS only publishes temporary DNS-01 TXT proof.
