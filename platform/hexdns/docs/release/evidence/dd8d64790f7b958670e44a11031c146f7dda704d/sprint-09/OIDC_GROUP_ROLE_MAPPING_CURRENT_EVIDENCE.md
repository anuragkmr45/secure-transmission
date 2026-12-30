---
title: OIDC Group Role Mapping Current Evidence
status: current
updated: 2026-08-01
owner: Security Engineering
source_commit: 7ba5778171efa546f348de6b0ace18ca9233382f
---

# OIDC Group Role Mapping Current Evidence

## Scope

Manager now applies configured OIDC group-to-role mappings after signed-token validation and issuer/subject binding to an existing active HexDNS user:

- OIDC tokens expose exact `groups` claim values to the authenticated principal.
- Malformed, duplicate or padded group claim values fail closed before authentication succeeds.
- Provider `groupMappings` are accepted only for known HexDNS roles.
- Mapped roles are merged into the authenticated actor permission projection.
- Unmapped external groups remain inert.

This does not implement LDAP bind/login, WebAuthn enrollment or production identity-provider acceptance.

## Verification

- Focused Dockerized Manager regressions pass:
  - `TestOIDCAuthenticatorValidatesRS256AndClaims`
  - `TestOIDCAuthenticatorRejectsUntrustedTokens`
  - `TestOIDCAccessTokenAppliesConfiguredGroupRoleMappings`
  - `TestIdentityProvidersAndAuditAnchoring`
  - `TestIdentityProviderCreateRejectsUnknownGroupMappingRoleBeforeAppend`
- `make test-manager` passes.
- Source gates before evidence sync pass:
  - OpenAPI route parity
  - `make fmt-check`
  - `git diff --check`
  - active-index validation
  - `make secret-scan`
  - `make contract-check-strict`

## Material Hashes

- `services/manager-api/internal/api/identity_audit.go` `979b8bde593860203c8b7e7a41ef59edccaca5d0a84343dc4244b3fa607c2a42`
- `services/manager-api/internal/api/oidc_auth_test.go` `af3bd1ae4cb45e47016ba8e43ae08f229a7c5b6c05d18ff92711465897939ffa`
- `services/manager-api/internal/api/security_test.go` `ca11a2788cd4179de0e251ffa3ee2712cd4cb8ff48d773800d705cd7bb86055c`
- `services/manager-api/internal/api/server.go` `9c6851eedc169de36c8b270855b37a041010f095f2e7b81601b595529a5f7d69`
- `services/manager-api/internal/identity/oidc.go` `624eccd31c0149fa79515616f89f6c039670f451b1ea0f24e2925f5222ff380f`
- `services/manager-api/internal/identity/oidc_test.go` `aec4f7e88c2ae79d57587d616b624fcadad2357a0c4da96a369848ad3232edb4`
- `services/manager-api/internal/security/security.go` `0be2cba33968ef58ff1e24fd0e1caaf3cfd477162ba849d6cf41a04614c9f1a3`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` `4c66a437747fc032cf9b6a62f053569f8b2085cb5556196e873595c42fb23827`

## Remaining Gates

WebAuthn enrollment, LDAP bind/login, production identity-provider acceptance, clean-target `HDNS-T0398`, external acceptance, UAT, release and GA remain open.
