# HexDNS Contract Tests

S6 adds HexShield-side contract tests for the verified HexDNS ACME DNS-01 Manager API contract.

## Source Of Truth

The tests use this repository contract copy:

- `docs/integrations/hexdns/HEXDNS_ADAPTER_CONTRACT_FOR_HEXSHIELD.md`
- `docs/integrations/hexdns/HEXDNS_COMPATIBILITY_FINAL.md`

The fixtures live in:

- `test/contract/hexdns-contract-fixtures.js`

The executable contract tests live in:

- `test/contract/hexdns-contract.test.js`

## Coverage

The S6 contract tests verify:

- base path `/api/v1/integrations/acme-dns01`
- `GET /capabilities`
- `POST /present`
- `POST /check`
- `POST /cleanup`
- `POST /cleanup-stale`
- required DNS-01 scopes
- TXT-only record support
- TTL range 30 through 300 seconds
- idempotency headers on non-GET contract operations
- contract request field names
- `cleanup-stale` operation normalization
- broad DNS admin scope rejection
- HTTP status to typed error mapping
- `propagated=false` mapped to a retryable failed self-check
- network failure redaction
- token and DNS-01 TXT value redaction from error JSON and adapter results

## Security Boundary

The tests use mocked fetch calls only. They must not call:

- PowerDNS
- HexDNS PostgreSQL
- zone files
- public DNS
- live HexDNS Manager API
- ACME or step-ca services

Raw DNS-01 TXT values and service account tokens in fixtures are test fragments only and must not appear in logs, docs evidence, tracker evidence, or final outputs.

## Commands

Run the focused contract suite:

```sh
node --test test/contract/hexdns-contract.test.js
```

Run the full repository suite:

```sh
npm test
```

S6 is dev verification only. Live HexDNS and step-ca E2E remains QA/e2e work and must not be marked `QA_FULL` until actual lab evidence exists.
