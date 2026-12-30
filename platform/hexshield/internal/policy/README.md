# Policy Package

S1 maps approved HexShield profiles to validation policy.

Supported profiles:

- `dev-local`
- `tls-server`
- `mtls-service`
- `mtls-device`
- `db-native-tls`
- `legacy-sidecar`
- `mesh-strict-mtls`
- `pq-tls-experimental`

The policy package does not implement cryptography or transport behavior. It defines safe intent for config validation and later renderer, adapter, SDK, and audit slices.

See `docs/configuration/HEXSHIELD_POLICY_PROFILES.md`.
