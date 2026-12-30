# Identity Provider Foundation Status Truth Model Evidence

## Scope

Bounded HDNS-CODEX-M3 Manager identity-provider status hardening.

Source commit `e2c54ae0b696a4dd356331c095787d185c763b19` makes LDAP/OIDC identity-provider foundation configuration report `status=foundation_configured` instead of `configured` when HexDNS has not proven runtime LDAP bind/login or OIDC authentication acceptance.

## Changed Runtime Truth

- Default LDAP/OIDC provider rows now distinguish feature/configuration foundation from runtime-active identity-provider acceptance.
- Created LDAP/OIDC provider rows now return `foundation_configured` until disabled by feature flags or activated by a real runtime authenticator path.
- Disabled providers still return `disabled`.
- The existing OIDC runtime authenticator override still reports `active` only when signed-token authentication is configured.

## Verification

- Expected-red focused Dockerized `go test ./internal/security -run TestDefaultIdentityProvidersDoesNotOverclaimFoundations -count=1 -v` failed before implementation because LDAP returned `status=configured`.
- Expected-red focused Dockerized `go test ./internal/api -run TestIdentityProviderCreateReportsFoundationConfigured -count=1 -v` failed before implementation because created LDAP returned `status=configured`.
- Focused Dockerized `go test ./internal/security -run TestDefaultIdentityProvidersDoesNotOverclaimFoundations -count=1 -v` passed after implementation.
- Focused Dockerized `go test ./internal/api -run TestIdentityProviderCreateReportsFoundationConfigured -count=1 -v` passed after implementation.
- Adjacent Dockerized `go test ./internal/api -run 'TestIdentityProvider(TestDoesNotOverclaimExternalValidation|CreateReportsFoundationConfigured)|TestIdentityProvidersAndAuditAnchoring' -count=1 -v` passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed unchanged.

## Artifact Hashes

- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` SHA-256 `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`
- `services/manager-api/internal/security/security.go` SHA-256 `519b11b266c8cb3ad5d83e409423b4e5ab7a0235b8707492e0b37d2a5012aacd`
- `services/manager-api/internal/security/security_test.go` SHA-256 `1c368e67b93feeb2801175c724018b936f2599fb0e72996d34395439065a666d`
- `services/manager-api/internal/api/identity_audit.go` SHA-256 `95764412dbbdca57484bcb0a95f0d378067a1f2428702ed87788d6bb8a930266`
- `services/manager-api/internal/api/security_test.go` SHA-256 `cd3cf2b635980fa3ed2797723698c4742a944768099f1aca6d9b1194ddeda4b9`

## Remaining Boundaries

This is bounded status truth-model evidence only. It does not prove LDAP bind/login, provider role/group mapping, production OIDC acceptance beyond existing bounded BFF/OIDC work, production identity-provider acceptance, clean-target `HDNS-T0398`, external acceptance, human UAT, release, or GA readiness.
