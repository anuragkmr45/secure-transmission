# Identity Provider Endpoint Shape Guard Evidence

Date: 2026-08-01T03:45:30+05:30

Source commit: `8fcf5533ee996a04ac8c85f7dde2514788d4f688`

## Scope

Bounded HDNS-CODEX-M3 Manager identity-provider configuration hardening.

Enabled LDAP and OIDC identity-provider foundations now validate endpoint shape before retention or shape-test success. LDAP endpoints must be exact `ldap://` or `ldaps://` URLs with a host and no embedded credentials, fragment, surrounding whitespace, or control characters. OIDC issuer endpoints must be exact `https://` URLs with a host and no embedded credentials, fragment, surrounding whitespace, or control characters.

The create route rejects unsafe enabled endpoint shapes before appending a provider or audit event. The provider test route also fails retained unsafe endpoint shapes instead of reporting them as `shape_validated`.

## Regression

Expected-red focused Dockerized regression before implementation:

```sh
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestIdentityProvider(CreateRejectsUnsafeEnabledEndpointBeforeAppend|TestRejectsUnsafeRetainedEndpointShape)' -count=1
```

Result: failed as expected because unsafe LDAP/OIDC endpoints were accepted at create time and an unsafe retained LDAP endpoint tested as `shape_validated`.

Focused Dockerized regression after implementation:

```sh
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestIdentityProvider(CreateRejectsUnsafeEnabledEndpointBeforeAppend|TestRejectsUnsafeRetainedEndpointShape|TestIdentityProviderTestDoesNotOverclaimExternalValidation|TestIdentityProviderCreateReportsFoundationConfigured)' -count=1
```

Result: passed.

Manager gate:

```sh
make test-manager
```

Result: passed.

Source gates:

```sh
make fmt-check
git diff --check
make secret-scan
make contract-check-strict
```

Result: passed.

## Source Hashes

```text
36d75270a2cc575bf7aa5ee0ebd0e61b5b4da29620c69b7d0442fe02eb390554  services/manager-api/internal/api/identity_audit.go
76b138591cd10d5766db4bc3a564c624d54ebdb118f5a33ff6efe0ee3155a246  services/manager-api/internal/api/security_test.go
32b0efe6f5eeca18dcf9d9866c3c88c80ede8ea37377d4f734e23a7c503ddd03  services/manager-api/openapi/openapi.yaml
```

## Non-Claims

This is bounded Manager API source-test evidence only. It does not implement LDAP bind/login, WebAuthn enrollment, production identity-provider acceptance, clean-target HDNS-T0398, browser UAT, external acceptance, release, production, or GA readiness.
