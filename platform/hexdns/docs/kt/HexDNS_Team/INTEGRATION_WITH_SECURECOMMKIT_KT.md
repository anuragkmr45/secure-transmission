# HexDNS + SecureCommKit Integration Contract

## Product boundary

HexDNS and SecureCommKit are independent products developed by separate teams.

HexDNS owns:

- authoritative/recursive DNS control plane
- Manager API
- DNS records, zones, RBAC, workflow, audit
- ACME DNS-01 TXT automation surface
- provider boundary to PowerDNS/Unbound/dnsdist

SecureCommKit owns:

- TLS/mTLS policy enforcement
- private CA and certificate lifecycle integration
- DNS provider abstraction
- HexDNS DNS-01 adapter
- CLI/operator flows
- GA readiness and evidence tracking
- future ACME/step-ca certificate issuance path

## Non-negotiable integration rule

SecureCommKit must integrate with HexDNS through the HexDNS Manager API only.

Forbidden for SecureCommKit:

```text
SecureCommKit -> PowerDNS API directly
SecureCommKit -> HexDNS PostgreSQL directly
SecureCommKit -> zone files directly
SecureCommKit -> broad DNS admin token
```

Required integration path:

```text
SecureCommKit / cert-manager webhook
  -> HTTPS/mTLS
  -> HexDNS Manager API
  -> HexDNS RBAC/audit/validation
  -> HexDNS provider boundary
  -> PowerDNS authoritative data plane
```

## HexDNS DNS-01 endpoint contract

Base path:

```text
/api/v1/integrations/acme-dns01
```

Endpoints:

```text
GET  /capabilities
POST /present
POST /check
POST /cleanup
POST /cleanup-stale
```

Required scopes:

```text
dns01:read
dns01:present
dns01:cleanup
dns01:check
dns01:zone:<zone-name>
```

Allowed DNS operation envelope:

```text
TXT only
_acme-challenge.* only
allowed zones only
create/read/check/delete only
short TTL policy
all actions audited
raw TXT values redacted
```

## Current proven status

```text
HexDNS L2 network proof: PASS
HexDNS L3 HTTPS/mTLS proof: PASS
SecureCommKit DNS-01 lifecycle over HexDNS L3 mTLS: PASS
Full step-ca certificate issuance L4: BLOCKED_STEPCA_MISSING
```

## Network readiness levels

```text
L0 localhost
  Developer smoke only. Not production.

L1 lab non-local
  Separate Docker/client process. Lab proof only.

L2 airgap network
  Non-loopback network path. Good network compatibility proof.

L3 production-secure network
  HTTPS or mTLS, internal FQDN/IP, SAN verification, no insecure TLS bypass.

L4 full certificate E2E
  SecureCommKit + HexDNS + step-ca DNS-01 certificate issued and cleanup verified.
```

## Current handoff paths

```text
Handoff JSON:
  /tmp/securecommkit-s17d/hexdns-s17d-handoff.json

HexDNS DNS-01 token file:
  /tmp/securecommkit-s17d/hexdns-dns01.token

HexDNS L3 trust bundle:
  /tmp/securecommkit-s17d/hexdns-l3-tls/ca.crt

HexDNS L3 client cert/key:
  /tmp/securecommkit-s17d/hexdns-l3-tls/client.crt
  /tmp/securecommkit-s17d/hexdns-l3-tls/client.key

L3 URL:
  https://hexdns-manager.lab.internal:8443
```

Do not print or commit token/private-key contents.

## Next integration milestone

Stage an offline `step-ca` runtime artifact and run S17D L4 certificate issuance proof:

```text
SecureCommKit
  -> HexDNS Manager API over mTLS
  -> DNS-01 present/check/cleanup
  -> step-ca validates DNS-01
  -> certificate issued
  -> chain verified
  -> cleanup verified
```

## HexDNS-team-specific integration reminders

HexDNS must treat SecureCommKit as an external client. The correct integration surface is the Manager API contract only. If a SecureCommKit request fails, diagnose at the Manager API contract boundary first: payload fields, zone normalization, trailing dots, TXT value handling, idempotency, mTLS, and token scopes. Do not workaround by giving SecureCommKit internal access.

