# HexDNS Team Knowledge Transfer

## Audience

This document is for the HexDNS development team. HexDNS is developed independently from SecureCommKit and integrates later through a contract-based Manager API surface.

## Project responsibility

HexDNS remains the DNS authority and DNS control plane for the on-prem air-gapped network.

HexDNS owns:

- Manager API
- DNS record CRUD and validation
- RBAC and service-account/token scopes
- workflow and audit
- PowerDNS authoritative provider boundary
- Unbound/dnsdist lab data plane
- ACME DNS-01 integration endpoint surface
- network-readiness proof for Manager API

HexDNS does not own:

- SecureCommKit internal SDKs
- SecureCommKit adapter implementation
- step-ca runtime unless explicitly added as separate lab dependency
- full certificate issuance orchestration

## Repository

```text
/Users/anuragkumar/Desktop/onprem-kit/airgap_dns
```

## Integration state

HexDNS has passed the required Manager API DNS-01 compatibility gate:

```text
ACME DNS-01 Manager API: PASS
TXT provider sync: PASS
Redaction: PASS
Manager API-only path: PASS
L2 network proof: PASS
L3 HTTPS/mTLS proof: PASS
```

Important HexDNS commits referenced during KT:

```text
277a209 - ACME DNS-01 compatibility work
347abca - L3 HTTPS/mTLS network proof and docs/scripts
4224f93 - L2 support verified from network profile/smoke tooling
```

## ACME DNS-01 endpoint surface

Base path:

```text
/api/v1/integrations/acme-dns01
```

Routes:

```text
GET  /api/v1/integrations/acme-dns01/capabilities
POST /api/v1/integrations/acme-dns01/present
POST /api/v1/integrations/acme-dns01/check
POST /api/v1/integrations/acme-dns01/cleanup
POST /api/v1/integrations/acme-dns01/cleanup-stale
```

Required scopes:

```text
dns01:read
dns01:present
dns01:cleanup
dns01:check
dns01:zone:<zone-name>
```

The SecureCommKit service account must not receive broad `records:write`.

## Security invariants owned by HexDNS

HexDNS must preserve these rules:

```text
Only TXT records are allowed for ACME automation.
Only _acme-challenge.* names are allowed.
Only explicitly allowed zones are allowed.
Every operation is audited.
Raw TXT challenge values are redacted.
Bearer tokens and Authorization headers are never logged.
Cleanup removes only automation-owned matching TXT values.
Manual TXT values are preserved.
Provider errors must redact token-like challenge material.
SecureCommKit path must never bypass Manager API.
```

## PowerDNS provider boundary

SecureCommKit sends raw logical TXT values to Manager API. HexDNS is responsible for encoding TXT values correctly for PowerDNS at the provider boundary. This was fixed after the first S17D handoff exposed TXT formatting failure.

The implementation now encodes TXT values with quote/backslash-safe TXT RDATA formatting while preserving Manager API semantics.

## Network readiness

HexDNS currently has:

```text
L0 localhost: PASS
L1 lab non-local: PASS
L2 lab/airgap-style network: PASS
L3 HTTPS/mTLS lab proof: PASS
L4 full SecureCommKit + step-ca E2E: BLOCKED by missing step-ca runtime outside HexDNS
```

L3 proof details:

```text
URL: https://hexdns-manager.lab.internal:8443
Trust bundle: /tmp/securecommkit-s17d/hexdns-l3-tls/ca.crt
Client cert: /tmp/securecommkit-s17d/hexdns-l3-tls/client.crt
Client key: /tmp/securecommkit-s17d/hexdns-l3-tls/client.key
Docker network: lab_lab
```

L3 verified:

```text
server certificate verification
certificate SAN match for hexdns-manager.lab.internal
mTLS client certificate required
capabilities/present/check/cleanup over mTLS
redaction
Manager API-only path
```

## Production deployment note

Lab FQDN and lab-generated certs are not production material.

Production target must be similar to:

```text
https://hexdns-manager.ops.prod.infra.local:8443
```

or an IP-based endpoint only if the certificate includes the IP SAN.

Production must use HTTPS or mTLS. Plain HTTP is lab-only.

## Current handoff files

```text
/tmp/securecommkit-s17d/hexdns-s17d-handoff.json
/tmp/securecommkit-s17d/HEXDNS_S17D_HANDOFF.md
/tmp/securecommkit-s17d/hexdns-dns01.token
/tmp/securecommkit-s17d/hexdns-l3-tls/ca.crt
/tmp/securecommkit-s17d/hexdns-l3-tls/client.crt
/tmp/securecommkit-s17d/hexdns-l3-tls/client.key
```

Do not print or commit token/private-key contents.

## What HexDNS team should do next

HexDNS is not blocking DNS-01 compatibility anymore. The team should:

1. Keep the Manager API DNS-01 contract stable.
2. Preserve L3 HTTPS/mTLS network profile.
3. Support SecureCommKit L4 step-ca testing by keeping lab running when needed.
4. Avoid any direct PowerDNS/PostgreSQL/zone-file path for SecureCommKit.
5. Later, help production teams replace lab FQDN/certs with real internal FQDN and internal CA.

## Do not do

```text
Do not give SecureCommKit PowerDNS API access.
Do not give SecureCommKit database access.
Do not use broad records:write for DNS-01 automation.
Do not log ACME TXT values.
Do not treat host.docker.internal or lab.internal as production evidence.
Do not claim L4 complete without step-ca certificate issuance.
```
