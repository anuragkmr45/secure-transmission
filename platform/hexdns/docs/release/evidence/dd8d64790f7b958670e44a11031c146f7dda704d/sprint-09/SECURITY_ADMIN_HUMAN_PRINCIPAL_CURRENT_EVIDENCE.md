# Security Administration Human Principal Current Evidence

Commit under test: current worktree after `1445f126`.

## Scope

This is an HDNS-M4 security-lifecycle increment for remaining public Manager security administration mutations. It hardens password-policy updates and security-session revocation against machine-principal execution.

This evidence does not change report, verification, or read-style security and audit routes such as compliance report generation, audit export, audit integrity verification, or audit anchoring. Those remain separate audit/evidence lifecycle surfaces.

## Implemented Behavior

- `PATCH /api/v1/security/password-policy` still requires `security:write`, and now also requires a human user principal before password-policy state mutation or audit append.
- `DELETE /api/v1/security/sessions/{id}` still requires `security:write`, and now also requires a human user principal before session revocation.
- API tokens with broad `security:write` scope receive generic, non-cacheable `403 FORBIDDEN` responses and audited `authz.human_principal_required` denials before those route handlers run.

## Verification

Dockerized focused Go tests:

```sh
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine sh -c 'gofmt -w internal/api/server.go internal/api/security_test.go && go test ./internal/api -run "Test(SecurityAdministrationMutationsRejectMachinePrincipalBeforeStateChange|SecurityControlPostEndpointsRejectUnsupportedQueryBeforeMutation|SecurityUserMutationsRejectUnsupportedQueryBeforeStateMutation|BreakGlassMutationsRejectMachinePrincipalBeforeStateChange|HumanAPITokenAdministration|IdentityProvider|IdentityProvidersAndAuditAnchoring)" -count=1'
```

Result: pass.

## Remaining Gaps

- Compliance report generation, audit export, audit integrity verification, and audit anchoring are separate audit/evidence lifecycle surfaces.
- No production identity provider, session-revocation, or password-policy UAT.
- No production trusted-time, secret, certificate, audit anchoring, or compliance retention acceptance.
