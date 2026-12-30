# Secure HTTP Transport

S3 adds a shared transport policy layer for future adapters.

The transport layer does not call HexDNS, step-ca, PowerDNS, PostgreSQL, or any network service. It prepares validated request options and file-backed material for later clients.

## Production Rules

The transport helper fails closed for:

- `http://` in `stage` or `prod`
- `http://` outside the explicit `dev-local` profile in `dev` or `lab`
- SSLv2, SSLv3, TLS 1.0, or TLS 1.1
- TLS 1.2 in `stage` or `prod` without an approved exception
- `insecureSkipVerify: true`
- `rejectUnauthorized: false`
- disabled server-name verification
- mTLS profiles without client certificate authentication
- mTLS enabled without cert/key files

## File Loading

`loadTokenFile()` trims token-file contents and rejects empty files. `loadMtlsMaterial()` reads cert, key, and CA bundle files only when paths are provided.

Errors include file paths and actionable messages, but never include token, key, or certificate contents.

## Idempotency

`createIdempotencyKey()` creates a stable-format key for future mutation calls. `createSecureTransportPlan()` attaches an `Idempotency-Key` header by default so later DNS-01 mutations do not hand-roll retry identifiers.

## Safe Diagnostics

Use `describeTransportPlan(plan)` for diagnostics. It redacts Authorization headers, token material, private key material, and loaded TLS material while preserving endpoint and policy metadata.
