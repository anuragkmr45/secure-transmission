# Secure DNS Transports

Slice 21 adds optional DoT/DoH/DoQ planning and rendering foundations for internal air-gapped DNS.

## Defaults

- `HEXDNS_SECURE_DNS_ENABLED=false`
- Classic UDP/TCP DNS remains active.
- Public ACME and public CA dependency are not used.
- Private certificate key material is never accepted through APIs.

## Supported State

- DoT: planned/renderable through dnsdist.
- DoH: planned/renderable through dnsdist.
- DoQ: modeled, but currently reported as unsupported until a QUIC-capable dnsdist build is validated.

## Manager APIs

- `GET /api/v1/secure-dns/policies`
- `POST /api/v1/secure-dns/policies`
- `GET /api/v1/secure-dns/listeners`
- `POST /api/v1/secure-dns/listeners`
- `POST /api/v1/secure-dns/listeners/{id}/validate`
- `GET /api/v1/secure-dns/status`

Enabled policies/listeners are rejected unless `HEXDNS_SECURE_DNS_ENABLED=true`.

## Agent Rendering

The agent renders dnsdist snippets from desired state:

- `addTLSLocal(...)` for DoT
- `addDOHLocal(...)` for DoH
- explicit unsupported comments for DoQ

Only local file paths for certificate, key, and CA files are rendered. Private key content must live only in local DNS engine/agent file paths with local OS permissions.

## Smoke

Run:

```sh
make lab-secure-dns-smoke
```

The smoke proves:

- secure DNS is disabled by default
- classic DNS still resolves internal names
- external recursion remains blocked/refused
- DoQ reports a documented unsupported result
- metrics expose secure DNS status without private key material
