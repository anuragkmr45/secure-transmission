# HexDNS DNS-01 Adapter

S5 implements the HexDNS Manager API client for HexShield DNS-01 operations.

Exports:

- `createHexDnsProvider(config, options)`
- `validateHexDnsConfig(config, options)`
- `assertHexDnsConfig(config, options)`
- `normalizeHexDnsConfig(config, options)`
- `createHexDnsTransportConfig(config)`
- `HexDnsAdapterError`

The adapter supports:

- `capabilities`
- `present`
- `check`
- `cleanup`
- `cleanupStale`

The only supported production integration path is the HexDNS Manager API under `/api/v1/integrations/acme-dns01`.

Do not add PowerDNS calls, HexDNS PostgreSQL access, zone-file writes, broad DNS admin permissions, or raw DNS-01 TXT logging here.

S6 contract fixtures and drift tests are documented in `docs/adapters/dns/HEXDNS_CONTRACT_TESTS.md`.
