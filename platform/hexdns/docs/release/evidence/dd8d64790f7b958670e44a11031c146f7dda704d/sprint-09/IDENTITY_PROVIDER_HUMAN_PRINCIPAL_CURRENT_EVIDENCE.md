# Identity Provider Human Principal Current Evidence

Commit under test: current worktree after `d9cb17e2`.

## Scope

This is an HDNS-M4 security-lifecycle increment for identity-provider configuration and test mutations. It hardens Manager identity-provider create and test routes against machine-principal execution.

This evidence does not prove provider-subject verification, production provider MFA ceremony, live provider HA/failover, or operator UAT.

## Implemented Behavior

- `POST /api/v1/security/identity/providers` still requires `security:write`, and now also requires a human user principal before the handler runs.
- `POST /api/v1/security/identity/providers/{id}/test` still requires `security:write`, and now also requires a human user principal before the handler runs.
- API tokens with `security:write` receive generic `403 FORBIDDEN` responses and redacted `authz.human_principal_required` denial audits.
- Machine-principal identity-provider requests are denied before provider configuration changes or provider-test audit/result side effects.
- Metadata-only identity-provider inventory remains available to scoped machine principals with `security:read`.

## Verification

Dockerized focused Go tests:

```sh
go test ./internal/api -run "Test(IdentityProvidersAndAuditAnchoring|IdentityProviderPostEndpointsRejectUnsupportedQueryBeforeMutation|IdentityProviderMutationsRejectMachinePrincipalBeforeMutation)" -count=1
```

## Remaining Gaps

- No accepted provider-subject verification or linking ceremony beyond existing OIDC binding constraints.
- No production provider MFA ceremony acceptance.
- No production identity provider HA/failover/load evidence.
- No independent operator UAT or release acceptance.
