# HexDNS Adapter Contract for HexShield

Status: HexShield-facing copy of the verified HexDNS ACME DNS-01 contract.

## Contract boundary

```text
HexShield or cert-manager DNS01 webhook
  -> HexDNS Manager API
  -> HexDNS DNS provider boundary
  -> Authoritative DNS
```

The Manager API is the only supported integration point. HexShield must not directly use PowerDNS, PostgreSQL, zone files, or any internal HexDNS store.

## Authentication

Current supported adapter authentication:

```http
Authorization: Bearer <redacted>
```

All mutation calls must send:

```http
Idempotency-Key: <unique-request-id>
```

Required service account profile:

```text
hexshield_acme_dns01_writer
```

Required scopes:

```text
dns01:read
dns01:present
dns01:cleanup
dns01:check
dns01:zone:<zone-name>
```

Do not grant full record or zone admin permissions.

## Endpoint summary

Base path:

```text
/api/v1/integrations/acme-dns01
```

| Endpoint | Purpose | Required scope |
|---|---|---|
| `GET /capabilities` | Discover DNS-01 integration rules | `dns01:read` |
| `POST /present` | Create/preserve one automation-owned TXT value | `dns01:present` + zone scope |
| `POST /check` | Confirm authoritative propagation | `dns01:check` + zone scope |
| `POST /cleanup` | Remove exact automation-owned TXT value | `dns01:cleanup` + zone scope |
| `POST /cleanup-stale` | Remove stale automation-owned challenge values | `dns01:cleanup` + zone scope |

## Present request

```json
{
  "zone": "prod.infra.local.",
  "fqdn": "api.signage.prod.infra.local.",
  "challenge_fqdn": "_acme-challenge.api.signage.prod.infra.local.",
  "value": "<redacted-acme-dns01-value>",
  "ttl": 60,
  "request_id": "optional-idempotency-key"
}
```

Required behavior:

- `challenge_fqdn` must be under `_acme-challenge.`.
- Record type is always TXT.
- TTL must be 30-300 seconds.
- Repeated request with same value is idempotent.
- Raw `value` must never be logged by HexShield.

## Check request

```json
{
  "zone": "prod.infra.local.",
  "challenge_fqdn": "_acme-challenge.api.signage.prod.infra.local.",
  "expected_value": "<redacted-acme-dns01-value>",
  "timeout_seconds": 120,
  "request_id": "optional-idempotency-key"
}
```

HexShield must treat `propagated=false` as a failed self-check even when HTTP status is 200.

## Cleanup request

```json
{
  "zone": "prod.infra.local.",
  "challenge_fqdn": "_acme-challenge.api.signage.prod.infra.local.",
  "value": "<redacted-acme-dns01-value>",
  "request_id": "optional-idempotency-key"
}
```

Cleanup must remove only the exact automation-owned TXT value. Manual values and other TXT values at the same owner must remain.

## Cleanup-stale request

```json
{
  "zone": "prod.infra.local.",
  "older_than_seconds": 3600,
  "request_id": "optional-idempotency-key"
}
```

Rules:

- Only automation-owned values are eligible.
- Only `_acme-challenge.*` TXT values are eligible.
- Manual, fresh, normal TXT, and non-TXT records are preserved.
- Threshold below 300 seconds is rejected.

## HexShield adapter config

```yaml
hex_shield:
  dns:
    provider: hexdns
    manager_api_url: https://hexdns-manager.ops.prod.infra.local
    auth:
      type: service_account_token
      token_file: /etc/hexshield/secrets/hexdns-token
    zones:
      - prod.infra.local.
      - signage.prod.infra.local.
    acme_dns01:
      ttl_seconds: 60
      propagation_timeout_seconds: 120
      cleanup_after_issue: true
```

## Security invariants

- Manager API only.
- No direct PowerDNS access.
- No direct database access.
- No zone-file writes.
- No full DNS admin token.
- TXT only.
- `_acme-challenge.*` only.
- Allowed zones only.
- Idempotency required for mutations.
- All DNS-01 actions audited by HexDNS.
- HexDNS audit includes `challenge_fqdn`.
- Raw TXT challenge values are write-only and redacted.
- HTTPS or mTLS is required in production.
