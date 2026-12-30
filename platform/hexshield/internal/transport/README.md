# Transport Package

S3 implements HexShield's shared transport policy helpers.

Exports:

- `createSecureTransportPlan(config, options)`
- `createTransportConfigFromHexShield(config, options)`
- `validateTransportConfig(config)`
- `loadTokenFile(path)`
- `loadMtlsMaterial(config)`
- `createIdempotencyKey(prefix)`
- `describeTransportPlan(plan)`

The package enforces HTTPS for production-like environments, rejects unsafe TLS verification bypasses, validates mTLS profile requirements, loads token/cert/key/CA files without logging contents, and creates mutation idempotency keys for later adapters.

This package does not call HexDNS, step-ca, or any external endpoint.
