# DNS Provider Interface

S4 defines the generic DNS provider contract used by later adapters.

This slice does not call HexDNS, PowerDNS, PostgreSQL, zone files, public DNS, private DNS, ACME, or step-ca. It defines validation, safe request models, typed errors, and a mock provider for adapter developers.

## Provider Contract

A DNS provider object must expose:

- `name`
- `capabilities()`
- `present(request)`
- `check(request)`
- `cleanup(request)`
- `cleanupStale(request)`

`validateDnsProvider()` checks that shape. `createMockDnsProvider()` returns an in-memory implementation for tests and developer smoke checks.

## DNS-01 Request Model

DNS-01 requests use:

- `challengeFqdn`: must start with `_acme-challenge.`
- `recordType`: must be `TXT`
- `value` or `expectedValue`: raw TXT value supplied by caller but never returned in diagnostics
- `ttl`: integer from 30 through 86400 seconds
- `idempotencyKey`: optional retry identifier for later mutation calls

Use `describeDns01Request()` for diagnostics. It reports metadata such as `challengeFqdn`, `recordType`, `ttl`, and whether a TXT value was supplied. It does not expose the raw TXT value.

## Capability Scope

Provider capabilities must be DNS-01 scoped. Broad DNS admin scopes are rejected by the capability validator.

Allowed scope examples:

- `dns01`
- `dns01:present`
- `dns01:cleanup`

Forbidden scope examples:

- broad zone admin permissions
- generic DNS write permissions
- PowerDNS access
- PostgreSQL access
- zone-file write access

## Error Model

`DnsProviderError` carries:

- `code`
- `operation`
- `provider`
- `retryable`
- `status`
- redacted `details`

Error details and JSON output must not contain raw TXT values, tokens, private keys, Authorization headers, or passwords.

## Adapter Boundary

S4 is adapter-neutral. The future HexDNS adapter must be implemented later and must use the HexDNS Manager API only. No S4 code should hard-code HexDNS endpoint paths or call HexDNS directly.
