# step-ca Private ACME Skeleton

S8 adds the HexShield CA provider contract and a step-ca private ACME configuration validator. S9 adds a dry-run DNS-01 orchestration path for operator verification without live issuance.

This slice does not issue certificates, create ACME orders, answer challenges, write private keys, contact step-ca, or contact DNS. It validates the shape and transport safety of the future step-ca integration.

## Config Shape

```yaml
hex_shield:
  version: v1alpha1
  app_id: signage-api
  environment: prod
  profile: mtls-service
  ca:
    provider: step-ca
    acme_directory_url: https://ca.security.prod.infra.local/acme/internal/directory
    trust_bundle_path: /etc/hexshield/trust/onprem-root.pem
    directory_timeout_seconds: 30
  tls_policy:
    min_version: TLS1.3
    verify_server_name: true
  mtls:
    enabled: true
    client_auth: required
    cert_file: /etc/hexshield/certs/signage-api-client.crt
    key_file: /etc/hexshield/private/signage-api-client.key
    ca_file: /etc/hexshield/trust/onprem-root.pem
```

## Validation Rules

- `ca.provider` must be `step-ca`.
- `ca.acme_directory_url` must be an absolute URL.
- Stage and production ACME directory URLs must not use plain HTTP.
- Plain HTTP is allowed only where the existing transport policy allows explicit dev/lab `dev-local` use.
- `ca.trust_bundle_path` is required so private CA trust is explicit.
- `ca.directory_timeout_seconds` must be 1 through 300 seconds when set.
- Inline CA secrets, account keys, private keys, tokens, and passwords are rejected.
- Existing TLS policy checks still reject legacy TLS, disabled verification, and unsafe bypass knobs.

## Operator Smoke

Validate the example step-ca config without issuing a certificate:

```sh
node cmd/hexshield/hexshield.js validate --config examples/config/hexshield.prod-mtls.yaml --json
```

The command validates the HexShield policy and step-ca ACME configuration only. It does not call step-ca and must not be used as proof of certificate issuance or production readiness.

## Current API Surface

S8 exposes:

- `internal/ca/provider.js`
- `internal/ca/stepca/client.js`

The step-ca provider supports only:

- `capabilities()`
- `validateConfig()`
- `describe()`

S9 dry-run support is documented in `docs/adapters/ca/DNS01_DRY_RUN_FLOW.md`.

Live certificate issuance, certificate storage, renewal, revocation, and audit evidence are later slices.
