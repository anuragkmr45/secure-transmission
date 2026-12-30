# HexDNS HexShield Contract v1

Status: stable integration candidate for bounded local M3 validation.

This package is the HexDNS-owned contract HexShield should pin for the v1 integration candidate. It covers the dedicated HexShield application-record API plus the ACME DNS-01 delegation routes advertised through HexShield capabilities.

It is not a production-ready release declaration. The candidate evidence records local Docker/lab Manager, Agent, PowerDNS, secondary, authoritative VIP, and independent observed-state proof. Production VIP, production deployment, broad UAT, and GA release gates remain outside this candidate package.

Secure Transmission reconciliation is documented separately under
`contracts/secure-transmission/v1/` and
`docs/integrations/SECURE_TRANSMISSION_RECONCILIATION_SNAPSHOT.md`. That
snapshot is a read-only recovery/projection interface; application-record
commands and per-change status remain governed by this HexShield contract.

## Version

- Contract semantic version: `1.1.0` (additive local candidate; wire API stays v1)
- Contract API version: `hexdns-hexshield-application-record-v1`
- HexDNS product version at candidate source: `0.22.0-rc3`
- Manager OpenAPI version at candidate source: `0.22.0-rc3`

## Operations

| Operation | Method and path |
| --- | --- |
| GetCapabilities | `GET /api/v1/integrations/hexshield/capabilities` |
| RequestApplicationRecord | `POST /api/v1/integrations/hexshield/application-records` |
| GetApplicationRecordChange | `GET /api/v1/integrations/hexshield/application-records/{changeId}` |
| GetApplicationRecordDesiredState | `GET /api/v1/integrations/hexshield/application-records/{changeId}/desired-state` |
| GetApplicationRecordObservedState | `GET /api/v1/integrations/hexshield/application-records/{changeId}/observed-state` |
| GetAuthoritativeVerification | `GET /api/v1/integrations/hexshield/application-records/{changeId}/authoritative-verification` |
| RequestApplicationRecordRemoval | `POST /api/v1/integrations/hexshield/application-record-removals` |
| GetApplicationRecordTombstone | `GET /api/v1/integrations/hexshield/application-records/{changeId}/tombstone` |
| RequestDNS01Present | `POST /api/v1/integrations/acme-dns01/present` |
| GetDNS01Status | `GET /api/v1/integrations/acme-dns01/status/{intentId}` |
| RequestDNS01Cleanup | `POST /api/v1/integrations/acme-dns01/cleanup` |
| RequestDNS01CleanupStale | `POST /api/v1/integrations/acme-dns01/cleanup-stale` |
| CheckDNS01Propagation | `POST /api/v1/integrations/acme-dns01/check` |

## Authentication And Authorization

All routes use Bearer API tokens or the authenticated Manager actor context. HexShield API-token callers need narrow permissions and ABAC scopes:

- `hexshield:read`
- `hexshield:application_records:write`
- `hexshield:zone:<zone-name>`
- `hexshield:environment:<environment>`
- `hexshield:site:<site>`
- `hexshield:application:<application-id>`
- `hexshield:fqdn:<fqdn>`
- `hexshield:record-type:<A|AAAA|CNAME>`
- `hexshield:gateway:<gateway-cluster-id>`
- `hexshield:gateway-value:<A|AAAA|CNAME>:<canonical-value>`
- `hexshield:max-ttl:<seconds>`

DNS-01 delegation uses:

- `dns01:read`
- `dns01:present`
- `dns01:cleanup`
- `dns01:check`
- `dns01:zone:<zone-name>`

DNS-01 stale cleanup requests must use `older_than_seconds` between `300` and `2592000` seconds, matching the Manager runtime safety bounds.

Application-record metadata strings such as service identity, application ID, environment, site, gateway cluster, correlation ID, namespace, approval ID, approver, and approval reason must be exact non-empty text: no surrounding whitespace and no control characters.

Required transport for production deployment is HTTPS with TLS termination approved for the Manager API. Internal service-to-service deployment profiles may require mTLS separately from this application contract.

## Truth Model

`202` or `providerStatus=intent_recorded` means Agent publication is pending. It does not mean DNS is live.

A HexShield application-record response with `deliveryStatus=desired_state_recorded` means the complete RRset desired-state change was recorded. It does not mean Agent apply, PowerDNS serving, secondary convergence, authoritative VIP answer, or DNS-01 propagation.

DNS-01 success requires fenced Agent publication and authoritative TXT observation according to policy. Application-record authoritative success requires Agent delivery, PowerDNS readback, secondary convergence, authoritative VIP answer, independent observer evidence, and no prohibited drift.

## Record Policy

Allowed application record types:

- `A`
- `AAAA`
- `CNAME` only when `cnameApproved=true`

Forbidden through this contract:

- `NS`
- `SOA`
- `DNSKEY`
- `DS`
- `TXT`
- `MX`
- `SRV`
- `PTR`
- `CAA`
- unrelated names
- unapproved gateway/VIP values
- backend literals for a mismatched record type
- partial TXT overwrite
- broad zone administration

## Files

- `openapi.yaml`: stable HexShield v1 contract surface.
- `schemas/`: request/response JSON schemas hashed by the candidate evidence.
  Result schemas constrain `failureCode` values to the published package
  error-code partitions and require DNS-01 `retryable` flags plus
  non-secret `auditEvidenceReference` handles on record, status,
  cleanup-stale, and propagation-check results. Cleanup-stale results also
  require non-secret `evidence`: stale cleanup intents use
  `source=manager-durable-cleanup-intent` with provider absence still pending,
  while terminal no-op results use `source=manager-store`.
- `fixtures/`: canonical request/response examples.
  DNS-01 status fixtures include pending Agent publication, Agent-applied
  present publication waiting for authoritative TXT observation, Agent-applied
  cleanup waiting for authoritative absence proof, and terminal observed/cleaned
  responses so bounded polling clients can pin retryability behavior without
  treating Agent delivery as DNS observation.
  Cleanup-stale fixtures include both retained stale cleanup intents and the
  terminal no-stale-intents no-op result so clients do not poll or claim cleanup
  proof when there was nothing stale to remove.
- `error-codes.json`: stable error-code set for this candidate.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: machine-readable candidate manifest and hashes.

## Retirement (1.1.0)

Use the approved publication writer and its existing exact scopes. Require both retirement operations before cleanup, not for publication. Submit the prior application generation, owner, complete expectedValues, expectedTtl and approval context (see OpenAPI). Retry an unchanged removal with its original idempotency key and a valid requestExpiresAt. A 409 ownership/expectation conflict requires review, never broad deletion. Desired absence or replay is not proof of delivery.

Only a matching tombstone with a later source generation, status authoritatively_removed and removed=true proves observed withdrawal. Require post-TTL primary, secondary, VIP and resolver evidence. Waiting, inconsistent and retired states cannot authorize access. Historical v1.0 publication evidence does not qualify the removal path; live removal and recovery require an isolated approved lab.
