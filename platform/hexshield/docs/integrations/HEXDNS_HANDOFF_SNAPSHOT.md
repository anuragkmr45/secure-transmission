# HexDNS Handoff Snapshot

Status: AS_BUILT external snapshot, not live truth
Owner: HexShield engineering
Source: HexDNS external audit snapshot supplied to this Goal Mode run
Last verified date: 2026-07-23
Verification method: Prompt-supplied external handoff plus HexShield contract fixture review.

## Snapshot Identity

HexDNS version: 0.22.0-rc3
HexDNS commit: a029e5784f06d551fd867f9f381ae5e81fe90e92
Audit date: 2026-07-23

This file preserves external handoff knowledge. A later HexDNS contract supersedes it only through a reviewed HexShield update.

## Current Safe Automation Surface

The safe automation contract is DNS-01 only:

- `GET /api/v1/version`
- `GET /api/v1/integrations/acme-dns01/capabilities`
- `POST /api/v1/integrations/acme-dns01/present`
- `POST /api/v1/integrations/acme-dns01/check`
- `POST /api/v1/integrations/acme-dns01/cleanup`
- `POST /api/v1/integrations/acme-dns01/cleanup-stale`

Expected characteristics:

- Bearer authentication exists.
- HTTPS is required for production.
- mTLS is recommended or site-policy controlled.
- DNS-01 permissions/scopes are required.
- Zone scope is required.
- Idempotency is supported.
- Challenge names are restricted to `_acme-challenge`.
- Record type is TXT only.
- DNS-01 TTL is bounded, expected as 30-300 seconds.
- Raw TXT values are redacted from outputs and evidence.
- Cleanup removes the exact automation-owned value.
- Existing TXT siblings are preserved.
- Check/polling is required.

## Missing Safe Contract

Do not assume HexDNS supports:

- dedicated HexShield application-record request API;
- application ID or generation binding;
- desired/observed application RRset APIs;
- authoritative verification resources;
- external webhook/event stream;
- writer leases;
- complete agent-only publication.

Generic record CRUD, generic provider mutation, direct change-set APIs, and lower-level provider APIs are forbidden as substitutes for the missing application-record contract.

## Supported Modes

`HEXDNS_DNS01`: use the scoped DNS-01 contract for real certificate workflows.

`MANUAL_DNS_WITH_INDEPENDENT_VERIFICATION`: generate exact operator DNS instructions, require the record to point at the approved Envoy gateway/VIP, wait in `DNS_MANUAL_ACTION_REQUIRED`, run an independent authoritative probe, store evidence, and never claim HexDNS application-record automation.

Dedicated application DNS interface names:

- `RequestApplicationRecord`
- `ReleaseApplicationRecord`
- `GetApplicationRecordChange`
- `GetApplicationRecordDesiredState`
- `GetApplicationRecordObservedState`
- `GetAuthoritativeVerification`

Feature flag: `HEXDNS_APPLICATION_RECORDS_ENABLED=false`.

HexShield keeps the application-record client feature-gated in `internal/integrations/hexdns/application-records.js`. When enabled against a compatible HexDNS Manager API, HexShield can request owned application records and reconcile authoritative state. If `GetCapabilities` advertises `ReleaseApplicationRecord`, HexShield can also release owned records through the dedicated contract. The manual request and independent observation flow in `internal/control-plane/application-dns.js` remains the default fallback when live application-record automation is disabled.

## Data Boundaries

HexShield may send scoped DNS data such as service identity, supported application identity/generation fields, environment, site, zone, exact FQDN, record type, gateway/VIP target, requested RRset, TTL, idempotency key, correlation ID, request expiry, and DNS-01 challenge data.

HexShield must never receive PowerDNS database credentials, PowerDNS administrator credentials, HexDNS PostgreSQL credentials, DNSSEC private keys, unrestricted TSIG keys, broad DNS administrator tokens, direct hidden-primary write access, direct database write access, direct zone-file write access, or NS/SOA/DNSKEY/DS modification authority.

HexDNS must never receive Envoy private keys, backend credentials, Keycloak passwords, browser sessions, OPA signing secrets, confidential policy inputs, device private keys, workload private keys, application business data, or protected-application database credentials.

## Current HexShield Naming Gap

Active HexShield code and maintained docs use `HexDNS` for the DNS product name. The provider key remains `hexdns`. Any future compatibility alias for an older product name must be internal-only, explicitly deprecated, and covered by migration tests.
