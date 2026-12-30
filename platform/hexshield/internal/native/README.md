# Native Protocol Helpers

S12 implements deterministic native TLS helper config generation for:

- PostgreSQL
- Valkey
- MinIO/S3
- NATS
- MQTT

The helpers live in `internal/native/configs.js`.

They do not open network connections, read private-key bytes, issue
certificates, or contact HexDNS. They generate copyable client settings from a
validated HexShield config while preserving these invariants:

- PostgreSQL uses `sslmode=verify-full`.
- Valkey uses `rediss://`.
- MinIO/S3 uses HTTPS.
- NATS uses `tls://`.
- MQTT uses `mqtts://`.
- File paths may be referenced, but raw key material, tokens, storage
  credentials, and raw DNS-01 TXT values are not emitted.

See `docs/native/NATIVE_TLS_HELPERS.md` for operator-facing usage.
