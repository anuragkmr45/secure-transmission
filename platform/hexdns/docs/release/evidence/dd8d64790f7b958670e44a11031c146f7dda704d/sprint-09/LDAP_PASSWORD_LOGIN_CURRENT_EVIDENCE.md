# LDAP Password Login Current Evidence

Source commit: `66eddb780d92956bd94afb27d6ac4a5b024b8ca4`

## Scope

Manager now supports an explicitly configured LDAP runtime password-login path for `HEXDNS_IDENTITY_PROVIDER=ldap`.

The implementation:

- Requires `HEXDNS_LDAP_ENABLED=true`, `HEXDNS_LDAP_URL`, `HEXDNS_LDAP_USER_DN_TEMPLATE`, and a bounded `HEXDNS_LDAP_TIMEOUT_SECONDS`.
- Accepts `ldaps://` directly and requires StartTLS for `ldap://` in the runtime authenticator.
- Performs an external simple bind through `github.com/go-ldap/ldap/v3`.
- Creates a Manager session only after the LDAP-authenticated account name maps to an existing active local HexDNS user.
- Keeps local HexDNS database roles authoritative.
- Fails closed without session creation for missing runtime LDAP configuration, LDAP bind failure, unknown local users, disabled local users, unsafe LDAP account names, and unsafe LDAP runtime configuration.
- Keeps OIDC and non-runtime enterprise-provider password login fail-closed with `IDENTITY_PROVIDER_LOGIN_UNAVAILABLE`.

## Verification

Passed:

- Dockerized focused identity/config/API set:
  `go test ./internal/identity ./internal/config ./internal/api -run 'TestLDAP|TestLoadLDAP|TestLocalLoginFailsClosedWhenEnterpriseIdentityProviderIsActive' -count=1`
- Dockerized adjacent identity/security/API set:
  `go test ./internal/identity ./internal/config ./internal/security ./internal/api ./cmd/hexdns-manager -run 'TestLDAP|TestLoadLDAP|TestLocalLoginFailsClosedWhenEnterpriseIdentityProviderIsActive|TestDefaultIdentityProvidersDoesNotOverclaimFoundations|TestIdentityProviderCreateReportsFoundationConfigured|TestIdentityProvidersAndAuditAnchoring' -count=1`
- Full Manager suite:
  `make test-manager`
- Source gates before implementation commit:
  `make fmt-check`, `git diff --check`, `make secret-scan`, and OpenAPI route parity.

Expected follow-up after source commit:

- HexShield integration candidate repin, because Manager OpenAPI text is a candidate material path.
- `make contract-check-strict` after the candidate repin.

## Boundaries

This is bounded HDNS-CODEX-M3 Manager LDAP password-login implementation and source-test evidence.

It is not production identity-provider acceptance, provider MFA ceremony acceptance, broad browser UAT, clean-target frontend Docker qualification, release approval, production readiness, or GA.
