# Break-Glass Human Principal Current Evidence

Commit under test: current worktree after `3b0a8c63`.

## Scope

This is an HDNS-M4 security-lifecycle increment for break-glass activation and deactivation. It hardens Manager break-glass state mutations against machine-principal execution.

This evidence does not prove a production break-glass ceremony, dual control, incident ticketing, post-use review, or operator UAT.

## Implemented Behavior

- `POST /api/v1/security/break-glass/activate` still requires `security:write`, and now also requires a human user principal before the handler runs.
- `POST /api/v1/security/break-glass/deactivate` still requires `security:write`, and now also requires a human user principal before the handler runs.
- API tokens with `security:write` receive generic `403 FORBIDDEN` responses and redacted `authz.human_principal_required` denial audits.
- Machine-principal break-glass requests are denied before activation or deactivation state changes.

## Verification

Dockerized focused Go tests:

```sh
go test ./internal/api -run "Test(BreakGlassMutationsRejectMachinePrincipalBeforeStateChange|APITokenCannotAdministerAPITokenCredentials|SecurityMutationEndpointsRejectUnsupportedQueryBeforeMutation|SecurityUserAdministrationAndAuthEventContracts)" -count=1
```

## Remaining Gaps

- No production break-glass dual-control ceremony.
- No incident ticket binding.
- No post-use review workflow.
- No independent operator UAT or release acceptance.
