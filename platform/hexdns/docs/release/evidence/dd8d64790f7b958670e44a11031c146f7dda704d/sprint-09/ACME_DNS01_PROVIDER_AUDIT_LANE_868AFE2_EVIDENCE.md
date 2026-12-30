# ACME DNS-01 provider audit lane evidence

Status: bounded implementation evidence; `HDNS-B0018` remains **In Progress**.

## Change

Commit `868afe2` classifies provider mutation audit events created by the
ACME DNS-01 integration as `acme_dns01_provider_mutation`. Human and governed
workflow provider mutations retain the existing `dns_provider_mutation` event
type. The classification is derived from the existing narrow reason
`acme dns-01 automation`; it does not expand the integration's permissions or
write paths.

## Evidence

Evidence:

- `services/manager-api/internal/api/server.go`: `zoneProviderMutationEvent`
  selects the ACME-specific event type only for the ACME automation reason and
  keeps the existing actor, correlation, idempotency, result, and error fields.
- `services/manager-api/internal/api/acme_dns01.go`: `syncACMEDNS01RRSet`
  supplies the narrow ACME reason while continuing to use the existing
  provider mutation fence, exact read-back, idempotency key, and reconciliation
  path.
- `services/manager-api/internal/api/acme_dns01_test.go`:
  `TestACMEDNS01ExactIdempotencyReplayDoesNotRedispatchProvider` verifies one
  provider dispatch on replay and asserts the resulting success event is
  `acme_dns01_provider_mutation`.

## Verification

- Focused Dockerized test:
  `go test ./internal/api -run 'TestACMEDNS01|TestProviderRecordMutationIdempotencyKey' -count=1` — pass.
- Dockerized `make test-manager` — all Manager packages pass.
- `make fmt-check` — pass.
- `make audit-integrity-smoke`, `make compliance-smoke`,
  `make identity-smoke`, and `make secret-scan` — pass.
- `make contract-check-strict` — pass before the documentation hash refresh.
- The first `make test-security` attempt could not start its isolated
  security-hardening container because an already-running repository lab
  network owns `172.28.53.0/24`; this is an environment precondition, not a
  test assertion. Existing security evidence at the preceding committed
  source remains valid for unchanged security paths.

## Boundary and remaining work

This slice makes audit ownership clearer; it does **not** implement the
unfinished asynchronous ACME generation/outbox worker, independent production
authoritative observation, SecureCommKit/HexShield certificate issuance,
renewal, installation, revocation, or CA rollover. Application/workload
certificate lifecycle remains external to HexDNS. HexDNS still publishes only
temporary `_acme-challenge` TXT proof through the Manager API.
