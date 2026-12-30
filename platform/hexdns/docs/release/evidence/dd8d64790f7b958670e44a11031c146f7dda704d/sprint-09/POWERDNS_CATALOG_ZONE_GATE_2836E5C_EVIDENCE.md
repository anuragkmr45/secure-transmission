# PowerDNS catalog-zone mutation gate

## Result

At committed source `2836e5c`, the PowerDNS provider now fails closed before a
non-dry-run V1 mutation when the provider read-back identifies either:

- a non-empty PowerDNS `catalog` membership; or
- PowerDNS `type` equal to `Producer` or `Consumer`.

The gate covers zone metadata update, zone deletion, RRset upsert, RRset
deletion, and DNSSEC enable/disable. A blocked mutation returns the typed
`DNS_CATALOG_ZONE_DISABLED` boundary to the Manager API, and the provider
mutation ledger records a normal failed attempt rather than quarantining the
operation as an unknown remote outcome.

## Evidence

Evidence:

- `services/manager-api/internal/dns/dns.go:16-44` defines the sentinel,
  typed error, catalog detection predicate, and provider-facing metadata fields.
- `services/manager-api/internal/dns/powerdns.go:205-237` gates zone update and
  deletion; `:297-308` performs the read-before-write preflight;
  `:310-340` gates RRset mutations; `:418-438` and the corresponding disable
  path gate DNSSEC mutations; `:239-273` carries catalog/type metadata from
  PowerDNS list/read responses.
- `services/manager-api/internal/api/server.go:2872-2885` and
  `:2994-3007` finish a blocked provider ledger attempt with
  `DNS_CATALOG_ZONE_DISABLED` instead of treating the preflight refusal as an
  ambiguous remote write; `:3655-3668` maps the error to HTTP 409.
- `services/manager-api/internal/api/dnssec_provider_fence.go:67-81` applies
  the same failed-ledger handling to the DNSSEC provider lane.
- `services/manager-api/internal/dns/powerdns_test.go` updates normal mutation
  tests for the GET preflight and adds catalog-member plus Producer/Consumer
  rejection tests. The handlers fail the test if any write is attempted after
  catalog metadata is observed.

## Verification

Evidence:

- `make test-manager` passed in Docker, including all Manager API and DNS
  provider tests.
- The focused Docker command with the repository mounted passed
  `go test ./internal/dns ./internal/api -count=1`.
- Dockerized `gofmt` and `git diff --check` passed before commit.

## Scope and remaining work

This is a provider-boundary safety gate, not a complete PowerDNS catalog
workflow. It does not implement catalog creation, catalog membership changes,
producer publication, consumer cascade/deletion semantics, Agent-only writer
fencing, an independent observer, forward recovery, mixed-version rollout,
failover/PITR, production UAT, or clean-target ARM64 qualification. Those
requirements remain open and must not be represented as complete by this
evidence.

Dry-run planning remains available and does not call the provider preflight;
operators therefore must not treat a dry-run plan as proof that a later
catalog-managed mutation is executable.
