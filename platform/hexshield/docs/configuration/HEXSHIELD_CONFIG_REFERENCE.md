# HexShield Config Reference

S1 introduces the `hexshield.yaml` configuration surface and a dependency-free validator for the documented YAML subset used by HexShield examples.

## Document Shape

The root key is `hex_shield`. The current schema version is `v1alpha1`.

Required fields:

- `version`: must be `v1alpha1`.
- `app_id`: 2-63 characters using letters, numbers, dot, dash, or underscore.
- `environment`: one of `dev`, `lab`, `stage`, or `prod`.
- `profile`: one of the approved policy profiles.

Optional sections reserved for this and later slices:

- `dns`
- `ca`
- `tls_policy`
- `mtls`
- `native`
- `legacy_sidecar`
- `entropy`
- `pq_tls`
- `overlays`
- `metadata`

Unknown root or top-level `hex_shield` fields fail validation.

## Private CA Settings

S8 defines the initial `ca` section for step-ca private ACME configuration validation.

Required fields when `ca` is present:

- `provider`: currently `step-ca`.
- `acme_directory_url`: absolute step-ca ACME directory URL.
- `trust_bundle_path`: path to the private CA trust bundle.

Optional fields:

- `acme_profile`: step-ca ACME profile name, when the CA uses profiles.
- `directory_timeout_seconds`: ACME directory request timeout from 1 through 300 seconds.
- `server_name`: server-name override for ACME transport verification.

Example:

```yaml
hex_shield:
  ca:
    provider: step-ca
    acme_directory_url: https://ca.security.prod.infra.local/acme/internal/directory
    trust_bundle_path: /etc/hexshield/trust/onprem-root.pem
```

S8 validates this configuration only. It does not create ACME orders, issue certificates, write private keys, or contact step-ca.

Stage and production ACME directory URLs must use HTTPS/TLS or mTLS. Inline CA secrets, account keys, private keys, tokens, and passwords are rejected.

## Entropy Settings

`hex_shield.entropy` declares OS-level QRNG/HWRNG evidence policy. HexShield supports only QRNG card method 1 in this slice: QRNG card, vendor Linux driver, `/dev/hwrng`, rngd/rng-tools, kernel entropy pool, and external key-generation tools.

Allowed example:

```yaml
hex_shield:
  entropy:
    mode: os-hwrng
    device: /dev/hwrng
    service: rngd
    require_kernel_entropy_pool: true
    evidence_dir: evidence/entropy
    expected_driver: supernet_qrng
    expected_available_driver: supernet_qrng
    require_rngd: true
    require_vendor_health: true
    allow_raw_seed_in_config: false
```

Rules:

- `mode` must be `os-hwrng`.
- REST/API/HTTP QRNG modes are rejected in this slice.
- `device` must be `/dev/hwrng`.
- config validation does not read `/dev/hwrng`.
- evidence files must be redacted before audit output.
- `seed`, `randomSeed`, `seedFile`, `rawEntropy`, `raw_entropy`, `entropyBytes`, `entropy_bytes`, `qrngBytes`, `qrng_bytes`, `randomBytes`, `random_bytes`, `privateKey`, `private_key`, `keyMaterial`, and `key_material` are forbidden.
- `allow_raw_seed_in_config: true` is forbidden.
- HexShield does not generate production private/public keys.

See `docs/security/QRNG_OS_HWRNG_ENTROPY.md`.

## Post-Quantum TLS Settings

`hex_shield.pq_tls` provides controlled policy and evidence handling for OpenSSL 3.5-style PQC support. It does not implement post-quantum algorithms.

Supported modes:

- `off`
- `audit-only`
- `prefer-hybrid`
- `require-hybrid`

Example audit-only:

```yaml
hex_shield:
  profile: pq-tls-experimental
  pq_tls:
    enabled: true
    experimental: true
    mode: audit-only
    provider: openssl
    min_tls_version: TLSv1.3
    preferred_groups:
      - X25519MLKEM768
      - X25519
    allow_classical_fallback: true
    require_runtime_capability: false
    require_negotiated_group_evidence: false
    openssl:
      min_version: "3.5.0"
      require_default_provider: true
```

Strict hybrid policy requires TLS 1.3, at least one hybrid group such as `X25519MLKEM768`, `allow_classical_fallback: false`, and runtime evidence before production claims can pass.

## Environment Overlays

`hex_shield.overlays.<environment>` can override the base config for `dev`, `lab`, `stage`, or `prod`.

The validator applies the requested overlay and then runs the full policy gate. This means production cannot inherit a dev HTTP allowance unless the prod overlay explicitly clears it.

Example:

```yaml
hex_shield:
  version: v1alpha1
  app_id: signage-api
  environment: dev
  profile: dev-local
  tls_policy:
    allow_plain_http: true
    endpoint_url: http://127.0.0.1:8080
  overlays:
    prod:
      environment: prod
      profile: mtls-service
      tls_policy:
        allow_plain_http: false
        production_http_allowed: false
        min_version: TLS1.3
      mtls:
        enabled: true
        client_auth: required
```

Validate a specific overlay with:

```bash
node cmd/hexshield/hexshield.js validate --config hexshield.yaml --environment prod
```

## Production Policy Gates

Stage and production validation fails closed for:

- plain HTTP URLs
- `production_http_allowed: true`
- `allow_plain_http: true`
- SSLv2, SSLv3, TLS 1.0, or TLS 1.1
- TLS 1.2 without an approved exception
- `allow_tls12_fallback: true` without an approved exception
- disabled server-name verification
- `insecureSkipVerify: true`
- `rejectUnauthorized: false`
- `verify: false`
- PostgreSQL-style `sslmode` values that disable verification

The validator reports field paths and messages only. It does not print token contents, private keys, raw ACME TXT challenge values, or config section values.
