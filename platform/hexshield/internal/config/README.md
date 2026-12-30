# Config Package

S1 implements the `hexshield.yaml` loader and validator for the current dependency-free Node bootstrap.

Supported entrypoints:

- `loadConfigFile(path, options)`
- `validateConfigFile(path, options)`
- `loadConfigFromText(text, options)`
- `validateConfigText(text, options)`

The validator applies optional environment overlays, rejects unknown top-level fields, and fails closed for production policy violations such as plain HTTP, legacy TLS, disabled verification, weak PostgreSQL `sslmode`, and accidental post-quantum TLS enablement.

See `docs/configuration/HEXSHIELD_CONFIG_REFERENCE.md`.
