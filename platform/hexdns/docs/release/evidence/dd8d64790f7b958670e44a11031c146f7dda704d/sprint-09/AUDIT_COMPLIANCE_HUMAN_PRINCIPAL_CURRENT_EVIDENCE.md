# Audit Compliance Human Principal Current Evidence

Commit under test: current worktree after `77df3b40`.

## Scope

This is an HDNS-M4 security-lifecycle increment for public audit and compliance evidence-creation endpoints. It hardens:

- `POST /api/v1/security/compliance/report`
- `POST /api/v1/audit/integrity/verify`
- `POST /api/v1/audit/export`
- `POST /api/v1/audit/anchor`

This evidence does not change read-only compliance summary, audit integrity status, audit export read, or audit anchor inventory routes.

## Implemented Behavior

- The guarded routes still require their existing `security:write` or `audit:read` authorization, and now also require a human user principal before the route handler runs.
- Scoped API tokens receive generic, non-cacheable `403 FORBIDDEN` responses and audited `authz.human_principal_required` denials before compliance report audit events, audit-integrity verification audit events, audit-export audit events, or local audit-anchor files are created.

## Verification

Dockerized focused Go tests:

```sh
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine sh -c 'gofmt -w internal/api/server.go internal/api/security_test.go && go test ./internal/api -run "Test(AuditComplianceEvidenceMutationsRejectMachinePrincipalBeforeSideEffects|AuditIntegrityAndCompliance|IdentityProvidersAndAuditAnchoring|SecurityControlPostEndpointsRejectUnsupportedQueryBeforeMutation|SecurityUserMutationsRejectUnsupportedQueryBeforeStateMutation|SecurityAdministrationMutationsRejectMachinePrincipalBeforeStateChange|HumanAPITokenAdministration|IdentityProvider|IdentityProvidersAndAuditAnchoring)" -count=1'
```

Result: pass.

## Remaining Gaps

- Read-only compliance summary, audit integrity status, audit export read, and audit anchor inventory routes are unchanged.
- Production trusted time, external/WORM audit anchoring, compliance retention, operator UAT, clean-target T0398, release, production, and GA remain open.
