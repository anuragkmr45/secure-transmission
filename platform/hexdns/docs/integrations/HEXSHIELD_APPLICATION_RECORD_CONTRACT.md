# HexShield Application-Record Contract

Status: `IMPLEMENTED_AND_RUNTIME_VERIFIED`

This is the bounded HexDNS-owned application-record contract for HexShield. HexDNS now publishes a stable bounded integration candidate at `contracts/hexdns-hexshield/v1` with machine-readable evidence in `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`.

The candidate is not a production-ready release declaration and does not replace the remaining production VIP, production observer, production Postgres/PowerDNS, broader Docker/UAT, or GA gates.

## Endpoints

Base path:

`/api/v1/integrations/hexshield`

Operations:

| Operation | Method and path |
| --- | --- |
| GetCapabilities | `GET /api/v1/integrations/hexshield/capabilities` |
| RequestApplicationRecord | `POST /api/v1/integrations/hexshield/application-records` |
| GetApplicationRecordChange | `GET /api/v1/integrations/hexshield/application-records/{changeId}` |
| GetApplicationRecordDesiredState | `GET /api/v1/integrations/hexshield/application-records/{changeId}/desired-state` |
| GetApplicationRecordObservedState | `GET /api/v1/integrations/hexshield/application-records/{changeId}/observed-state` |
| GetAuthoritativeVerification | `GET /api/v1/integrations/hexshield/application-records/{changeId}/authoritative-verification` |
| RequestDNS01Present | `POST /api/v1/integrations/acme-dns01/present` |
| GetDNS01Status | `GET /api/v1/integrations/acme-dns01/status/{intentId}` |
| RequestDNS01Cleanup | `POST /api/v1/integrations/acme-dns01/cleanup` |
| RequestDNS01CleanupStale | `POST /api/v1/integrations/acme-dns01/cleanup-stale` |
| CheckDNS01Propagation | `POST /api/v1/integrations/acme-dns01/check` |

The read endpoints accept optional `fqdn` and `recordType` query filters together. Desired-state readback is Manager control-plane truth only. Observed-state and authoritative-verification responses use persisted independent observed-state artifacts when present; they do not copy desired state into observed truth.

HexDNS persists the HexShield request binding with the governed zone change set. `GetApplicationRecordChange`, desired-state, observed-state, and authoritative-verification reads can therefore omit filters and still return the retained application FQDN, record type, RRset, application metadata, request ID, gateway cluster, and audit evidence reference. If filters are supplied, they must match the retained binding; mismatched filters fail closed.

## Request Binding

`RequestApplicationRecord` requires an `Idempotency-Key` header and binds:

- HexShield service identity
- application ID
- application generation
- application owner
- environment
- site
- namespace when supplied
- zone
- exact lowercase FQDN
- record type
- complete RRset values
- gateway cluster ID
- approved gateway/VIP values
- TTL
- correlation ID
- request expiry
- approval context

Service identity, application metadata, environment, site, namespace, gateway cluster, correlation ID, approval ID, approver, and approval reason are exact text fields. Values with surrounding whitespace or control characters fail before a change set is recorded.

Allowed record types are `A`, `AAAA`, and `CNAME` only when `cnameApproved=true`.

Forbidden inputs include `NS`, `SOA`, `DNSKEY`, `DS`, TXT and other non-application record types, unrelated names, unapproved gateway/VIP values, backend literals for the wrong record type, and broad zone administration.

## Authorization

HexShield uses narrow permissions:

- `hexshield:read`
- `hexshield:application_records:write`

API-token callers must also carry exact ABAC scopes:

- `hexshield:zone:<zone-name>`
- `hexshield:environment:<environment>`
- `hexshield:site:<site>`
- `hexshield:application:<application-id>`
- `hexshield:fqdn:<fqdn>`
- `hexshield:record-type:<A|AAAA|CNAME>`
- `hexshield:gateway:<gateway-cluster-id>`
- `hexshield:gateway-value:<A|AAAA|CNAME>:<canonical-value>`
- `hexshield:max-ttl:<seconds>`

Gateway/VIP value scopes are type-aware and canonicalized, for example `hexshield:gateway-value:A:10.20.4.11`, `hexshield:gateway-value:AAAA:2001:db8::10`, and `hexshield:gateway-value:CNAME:gateway.prod.corp.internal.`.

These scopes do not grant direct PowerDNS, database, zone CRUD, generic record CRUD, or broad DNS administration.

DNS-01 operations use the ACME DNS-01 integration routes listed above with `dns01:read`, `dns01:present`, `dns01:cleanup`, `dns01:check`, and `dns01:zone:<zone-name>` scopes. A `202` DNS-01 response with `intent_recorded` means Agent publication is pending. It does not mean Agent apply, authoritative DNS liveness, or DNS-01 propagation. DNS-01 success requires fenced Agent publication and authoritative TXT observation according to policy; cleanup removes only the exact TXT value and preserves sibling TXT values.

`RequestDNS01CleanupStale` accepts `older_than_seconds` from `300` through `2592000` seconds. Values outside that range fail before provider mutation.

## Truth Semantics

A successful request records a complete RRset desired-state change through the zone change-set path and returns `deliveryStatus=desired_state_recorded`.

It does not mean:

- Agent applied the change
- PowerDNS is serving the change
- secondaries converged
- the authoritative VIP answers the RRset
- recursive resolvers have current data
- DNS is production verified

Full verification still requires signed desired-state acceptance, fenced Agent apply, PowerDNS readback, required secondary convergence, authoritative dnsdist/VIP answer, independent observer evidence, and no prohibited drift.

## Stable Candidate Package

HexShield should pin:

`contracts/hexdns-hexshield/v1`

The package contains:

- `openapi.yaml`
- request/response schemas in `schemas/`
- canonical fixtures in `fixtures/`
- `error-codes.json`
- `README.md`

The candidate manifest is:

`evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`

It sets `integration_candidate=true` because the bounded M3 candidate gates passed: contract tests, Docker/lab integration, DNS-01 Agent publication, application-record Agent publication, retained read binding, and independent observed authoritative verification. It keeps `release_eligibility=not_production_ready_bounded_integration_candidate`.
