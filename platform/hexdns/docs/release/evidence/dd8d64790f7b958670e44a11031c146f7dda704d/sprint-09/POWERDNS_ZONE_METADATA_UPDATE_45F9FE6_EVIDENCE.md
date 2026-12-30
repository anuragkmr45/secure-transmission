# PowerDNS zone metadata update — 45f9fe6

## Scope

Commit `45f9fe6` closes the explicit PowerDNS provider no-op in
`UpdateZone`. A non-dry-run Manager zone-kind update now calls the PowerDNS
HTTP API with `PUT /api/v1/servers/{server}/zones/{zone}` and a payload
containing only the Manager-owned `kind` field. Provider-owned masters,
nameservers, RRsets, DNSSEC metadata, and other zone fields are not synthesized
or cleared by this operation.

This is a bounded provider correctness fix. It does not make the PowerDNS
database a Manager source of truth, create a renewable writer lease, move all
publication through the Agent, or prove independent serving-state observation.

## Implementation evidence

Evidence:

- `services/manager-api/internal/dns/powerdns.go:205-219`:
  `PowerDNSProvider.UpdateZone` maps the Manager zone kind, sends a metadata-only
  `PUT`, returns a failed result when the provider call fails, and reports
  applied only after the HTTP mutation succeeds.
- `services/manager-api/internal/dns/powerdns.go:684-686`:
  `powerDNSZoneUpdate` intentionally contains only `kind`.
- `services/manager-api/internal/dns/powerdns_test.go:221-261`:
  `TestPowerDNSProviderUpdateZoneUsesPUTForManagerOwnedKind` verifies the
  canonical zone path, `PUT` method, `Slave` mapping, payload field scope, and
  applied result.
- `services/manager-api/internal/dns/powerdns.go:600-650`:
  the shared request path applies the API key, validates HTTP status, and
  represents mutating transport/status failures as an unknown mutation outcome
  for reconciliation.
- `docs/technical/02_TRD_Technical_Requirements.md:1183-1185`:
  the repository identifies the PowerDNS Authoritative HTTP API as the
  integration contract.

## Verification

Evidence:

- Dockerized focused tests:
  `go test ./internal/dns -run 'TestPowerDNSProvider(UpdateZone|CreateZone|UpsertRecordSet|DeleteRecordSet|DeleteZone|ReadZone)' -count=1`
  passed.
- Dockerized `make -j5 test-manager fmt-check lint contract-check-strict`
  passed. Manager packages and `internal/dns` passed; OpenAPI route parity was
  `191/191`, version consistency `13/13`, and all 11 Compose profiles rendered
  with zero errors. The repository still reports 364 non-strict Compose
  hardening baseline findings.
- No security, production, Agent-only writer, or GA claim is made by this
  bounded provider test.

## Remaining boundary

Manager compatibility/workflow paths can still call the PowerDNS provider while
the target architecture remains Agent-only publication after cutover. A
PowerDNS-enforced renewable writer lease, independent observer, multi-Manager
failover, forward recovery, and production/UAT acceptance remain open under
`HDNS-B0011`, `HDNS-B0012`, and `HDNS-B0018`.
