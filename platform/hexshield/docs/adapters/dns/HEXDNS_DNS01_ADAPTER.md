# HexDNS DNS-01 Adapter

S5 implements HexShield's HexDNS DNS-01 adapter against the verified HexDNS Manager API contract.

## Boundary

HexShield integrates with HexDNS only through:

```text
/api/v1/integrations/acme-dns01
```

The adapter does not call PowerDNS, HexDNS PostgreSQL, zone files, authoritative DNS internals, public DNS, ACME, or step-ca.

## Supported Operations

The adapter exposes the generic DNS provider methods:

- `capabilities()`
- `present(request)`
- `check(request)`
- `cleanup(request)`
- `cleanupStale(request)`

Manager API paths used:

- `GET /capabilities`
- `POST /present`
- `POST /check`
- `POST /cleanup`
- `POST /cleanup-stale`

## Configuration

HexShield config shape:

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
    acme_dns01:
      ttl_seconds: 60
      propagation_timeout_seconds: 120
      cleanup_stale_older_than_seconds: 3600
```

Production Manager API URLs must use HTTPS or mTLS. Plain HTTP is rejected for production-like environments.
For HTTPS/mTLS Manager API URLs, the adapter uses the configured trust bundle
and client certificate/key paths, keeps certificate verification enabled, and
relies on Node TLS hostname verification for the Manager API FQDN SAN.

For explicit lab-only proof runs, a lab config may set `environment: lab`,
`profile: dev-local`, and `dns.transport_profile: lab-http-nonlocal` to consume
a handoff-approved HTTP Manager API URL such as
`hexdns-manager.lab.internal`. The adapter maps `lab-http` and
`lab-http-nonlocal` to the existing `dev-local` transport enforcement only in
`environment: lab`; those aliases are rejected outside lab. Do not use lab HTTP
as production or whole-air-gap readiness evidence.

GA readiness classifies `127.0.0.1` as L0 developer smoke and
`host.docker.internal` as at most L1 lab non-local proof. L2 and higher require
non-loopback air-gap or production-secure network evidence; L3 requires HTTPS or
mTLS, and L4 requires actual step-ca certificate issuance.

## Security Rules

- HexDNS Manager API only.
- DNS-01 scopes only.
- No broad DNS admin permissions.
- TXT-only records.
- `_acme-challenge.*` names only.
- TTL must be 30 through 300 seconds.
- Cleanup-stale threshold must be at least 300 seconds.
- Mutating calls send an `Idempotency-Key`.
- `check` retries within the configured propagation timeout and treats
  `propagated=false` as a failed self-check.
- HexDNS Manager API responses may be either direct JSON bodies or envelopes
  with a `data` object; the adapter normalizes both shapes before evaluating
  propagation and cleanup results.
- Raw TXT values, tokens, Authorization headers, passwords, and private keys must not appear in errors, logs, responses, docs examples, or tracker evidence.

## Error Handling

The adapter maps Manager API failures to `HexDnsAdapterError` with safe metadata:

- `hexdns_unauthorized` for HTTP 401
- `hexdns_forbidden` for HTTP 403
- `hexdns_conflict` for HTTP 409
- `hexdns_dns01_not_propagated` for propagated-false checks
- `hexdns_http_error` for other HTTP failures

Error JSON is redacted before it leaves the adapter.

## Contract Tests

S6 adds HexShield-side contract fixtures and tests for the verified HexDNS Manager API contract.

See `docs/adapters/dns/HEXDNS_CONTRACT_TESTS.md`.
