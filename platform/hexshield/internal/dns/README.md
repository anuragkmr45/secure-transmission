# DNS Package

S4 implements HexShield's generic DNS provider interface.

Exports:

- `validateDnsProvider(provider)`
- `assertDnsProvider(provider)`
- `validateDnsProviderCapabilities(capabilities)`
- `assertDnsProviderCapabilities(capabilities)`
- `validateDns01PresentRequest(request)`
- `validateDns01CheckRequest(request)`
- `validateDns01CleanupRequest(request)`
- `validateDns01CleanupStaleRequest(request)`
- `describeDns01Request(request)`
- `createMockDnsProvider(options)`
- `DnsProviderError`

The interface is DNS-01 focused and TXT-only for `_acme-challenge.*` records. It models provider capabilities, `present`, `check`, `cleanup`, and `cleanupStale` operations without implementing any production provider.

S5 adds the HexDNS DNS-01 adapter in `internal/dns/hexdns/`. That adapter must use the HexDNS Manager API only.

Do not add direct PowerDNS, direct HexDNS PostgreSQL, or zone-file integration paths here.
