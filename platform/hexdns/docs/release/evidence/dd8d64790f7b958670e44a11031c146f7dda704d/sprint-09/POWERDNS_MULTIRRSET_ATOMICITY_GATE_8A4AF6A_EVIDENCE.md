# PowerDNS multi-RRset atomicity gate

## Result

At committed source `8a4af6a`, the PowerDNS provider rejects a non-dry-run
zone create containing more than one RRset before constructing or sending the
HTTP request. The rejection is explicit because the repository has no
supported-profile failure-injection proof that a PowerDNS multi-RRset serving
write is all-or-none. A single RRset with multiple values remains a single
RRset operation and is not rejected by this gate.

The Manager provider-mutation ledger records the deterministic refusal as
`DNS_MULTIRRSET_ATOMICITY_UNPROVEN`, and the HTTP error boundary returns HTTP
409. This is distinct from an unknown remote outcome: no provider write was
dispatched, so quarantine is not used.

## Evidence

Evidence:

- `services/manager-api/internal/dns/dns.go:22-49` defines the sentinel and
  typed error carrying the zone and RRset count.
- `services/manager-api/internal/dns/powerdns.go:180-208` applies the gate
  before the PowerDNS zone-create POST.
- `services/manager-api/internal/api/server.go:2872-2889` finalizes the
  provider ledger as a normal failed attempt with the deterministic error code;
  `:3659-3676` maps the boundary to HTTP 409.
- `services/manager-api/internal/dns/powerdns_test.go:221-241` proves a
  multi-RRset create returns `ErrMultiRRSetAtomicityUnproven` and that the test
  server receives no HTTP request. The existing single-RRset create test
  continues to validate the normal PowerDNS payload.

## Verification

Evidence:

- `make test-manager` passed all Manager packages, including API and PowerDNS
  tests.
- Focused Dockerized `go test ./internal/dns ./internal/api -count=1` passed.
- Dockerized `gofmt` and `git diff --check` passed.

## Scope and remaining work

This is a fail-closed eligibility gate, not proof of serving-side atomicity. It
does not implement a transactional PowerDNS/PostgreSQL serving path, injected
failure tests between every RRset/commit/response boundary, multi-RRset update
or delete atomicity, Agent-only writer fencing, independent authoritative
observation, compensation/forward recovery, failover/PITR, production UAT,
clean-target ARM64 qualification, release provenance, or GA readiness.

Dry-run planning remains available, but a dry-run is not evidence that a
multi-RRset serving write is eligible for activation.
