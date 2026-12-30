# HexDNS Secure Transmission Snapshot Contract v1

Status: implemented and locally verified; target-site acceptance pending.

Canonical poll:

```text
GET /api/v1/integrations/secure-transmission/snapshot?after_generation=N&schema_version=1
```

The unhyphenated path is a deprecated compatibility alias. The response is a
raw, closed, signed provider envelope, not the standard HexDNS API wrapper.

Files:

- `hexdns-snapshot.v1.schema.json`
- `hexdns-snapshot.v1.fixture.json`
- `provider-error.v1.schema.json`
- `../v2/hexdns-snapshot.v2.schema.json` (implemented, approval-gated)

Production v1 uses purpose-separated Ed25519 and includes no embedded trust
key. Authentication requires the deployment mTLS boundary plus an exact
scoped reader token. Successful responses are HTTP 200, JSON, `no-store`,
identity/unencoded, complete, coherent, and bounded to 1 MiB. Generation is a
durable positive source sequence and does not use SOA serials or timestamps.

Records use stable `applicationId` and `applicationGeneration`. Resolver views
are persistent observations. Explicit removal creates retained tombstones only
after complete Agent, authoritative, VIP, resolver and independent absence
evidence. Secrets, private keys, raw tokens, TSIG and DNSSEC key material are
forbidden from the projection.

The contract has no v1 paging or deltas. If the authorized complete projection
does not fit, HexDNS returns a typed failure rather than partial state. The
reference 1 MiB measurement fits about 1,257 representative records; 10,000
representative records do not fit and are a capacity blocker requiring a
future separately approved contract version.

See `../../../docs/integrations/SECURE_TRANSMISSION_RECONCILIATION_SNAPSHOT.md`
for lifecycle, deployment, recovery, tests and external gates.
