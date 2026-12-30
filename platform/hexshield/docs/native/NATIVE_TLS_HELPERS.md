# Native TLS Helper Configs

S12 adds copyable native TLS settings for application clients that connect directly
to PostgreSQL, Valkey, MinIO/S3, NATS, and MQTT.

The helpers do not open network connections, read private-key bytes, issue
certificates, or contact HexDNS. They transform a validated HexShield config
into protocol-specific client settings with verification enabled.

## CLI

```bash
node cmd/hexshield/hexshield.js native postgres \
  --config examples/config/hexshield.prod-mtls.yaml \
  --host postgres.prod.infra.local \
  --database signage \
  --username signage_app \
  --json
```

Supported targets:

- `postgres`
- `valkey`
- `minio`
- `nats`
- `mqtt`

Common options:

- `--config <path>` loads and validates `hexshield.yaml`.
- `--environment <dev|lab|stage|prod>` selects an overlay.
- `--host <host>` and `--port <port>` set the native endpoint.
- `--endpoint-url <url>` can be used instead of host and port.
- `--server-name <name>` sets the DNS/SAN name used for verification.

The CLI always emits JSON. Output references certificate, key, and trust bundle
file paths, but it never includes key bytes, tokens, raw DNS-01 TXT values, or
storage credentials.

## Generated Settings

PostgreSQL:

- emits a `postgresql://` DSN with `sslmode=verify-full`
- emits libpq-style `sslrootcert`, `sslcert`, and `sslkey` file-path settings
- emits Node PostgreSQL TLS options with `rejectUnauthorized: true`

Valkey:

- emits `rediss://` endpoints only
- emits TLS socket options with server-name verification

MinIO/S3:

- emits HTTPS endpoints only
- emits MinIO JavaScript and AWS SDK endpoint settings without credentials

NATS:

- emits `tls://` server URLs
- includes client certificate material when the selected HexShield policy
  requires mTLS

MQTT:

- emits `mqtts://` URLs
- includes client certificate material when the selected HexShield policy
  requires mTLS

## Rejection Rules

The native helpers reject unsafe settings instead of silently weakening policy:

- PostgreSQL modes other than `verify-full`
- non-TLS Valkey endpoints
- non-HTTPS MinIO/S3 endpoints
- non-TLS NATS endpoints
- non-TLS MQTT endpoints
- inline endpoint credentials
- missing CA/trust bundle paths
- missing client certificate/key file paths when mTLS is required
- disabled server-name or client-certificate verification
- stage/production policies below TLS 1.3

Plain HTTP remains allowed only in explicit dev/lab profile paths elsewhere in
HexShield. These native helpers are secure output helpers and do not render
plaintext client settings.

## Security Boundaries

S12 does not add SDK wrappers or live integration tests. It does not connect to
PostgreSQL, Valkey, MinIO, NATS, MQTT, step-ca, or HexDNS.

HexDNS remains the DNS authority. HexShield HexDNS integration must use
the HexDNS Manager API only; these native helpers never call PowerDNS, never
write to HexDNS PostgreSQL, and never write zone files.
