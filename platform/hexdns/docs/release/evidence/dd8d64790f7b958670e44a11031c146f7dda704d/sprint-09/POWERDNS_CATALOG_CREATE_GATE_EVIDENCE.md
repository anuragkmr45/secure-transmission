# PowerDNS catalog-zone create gate

## Result

At the current source, the PowerDNS provider rejects a non-dry-run zone create
that carries catalog metadata (`catalog`, `Producer`, or `Consumer`) before an
HTTP write is attempted. This closes the create-side omission in the existing
catalog mutation boundary. The response remains a typed
`DNS_CATALOG_ZONE_DISABLED` path when surfaced through the Manager API.

## Evidence

Evidence:

- `services/manager-api/internal/dns/powerdns.go:182-198` checks the requested
  zone itself before constructing or dispatching the PowerDNS POST. This is
  needed because a new zone has no existing provider object to preflight.
- `services/manager-api/internal/dns/dns.go:63-67` defines catalog detection
  for an explicit catalog reference and PowerDNS producer/consumer metadata.
- `services/manager-api/internal/dns/powerdns_test.go:243-262` proves a
  catalog producer create returns `ErrCatalogZoneMutation`, reports no apply,
  and never reaches the HTTP test server.
- `services/manager-api/internal/dns/powerdns_test.go:560-608` continues to
  cover catalog-member and producer/consumer update/delete rejection.

## Verification

Evidence:

- Dockerized focused PowerDNS tests passed for normal create, multi-RRset
  create rejection, catalog create rejection, catalog-member rejection, and
  producer/consumer rejection.
- `git diff --check` passed.

## Scope and remaining work

This is a bounded provider eligibility fence. It does not implement catalog
zone lifecycle, catalog membership synchronization, canary/cutover safeguards,
mass-deletion prevention, Agent-only PowerDNS writing, renewable writer
fencing, independent observation, forward recovery, failover/PITR, production
UAT, clean-target ARM64 qualification, or GA readiness. The broader `HDNS-T0425`
catalog cutover story remains open.
