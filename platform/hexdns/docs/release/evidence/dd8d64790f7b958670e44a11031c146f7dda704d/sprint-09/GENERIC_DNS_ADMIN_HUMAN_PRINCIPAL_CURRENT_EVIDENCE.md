# Generic DNS Admin Human Principal Current Evidence

Commit under test: current worktree after `6790dd44`.

## Scope

This is an HDNS-M4 security-lifecycle increment for generic DNS administration and compatibility mutation routes. It hardens zone CRUD, record CRUD, zone change-set application, and provider-mutation reconcile/clear routes against machine-principal execution.

This evidence does not change ACME DNS-01, HexShield application-record, workflow, direct DNS apply, Agent node-auth, topology observer/check ingestion, or read/plan/query routes.

## Implemented Behavior

- `POST /api/v1/zones`, `PATCH /api/v1/zones/{id}`, and `DELETE /api/v1/zones/{id}` still require `zones:write`, and now also require a human user principal before zone state mutation.
- `POST /api/v1/zones/{id}/records`, `PATCH /api/v1/records/{id}`, and `DELETE /api/v1/records/{id}` still require `records:write`, and now also require a human user principal before record state mutation.
- `POST /api/v1/zones/{id}/change-sets` still requires `records:write`, and now also requires a human user principal before desired-state mutation.
- `POST /api/v1/zones/{id}/provider-mutations/{attemptId}/reconcile` and `POST /api/v1/zones/{id}/provider-mutations/{attemptId}/clear` still require `dns:apply`, and now also require a human user principal before provider readback, reconciliation, clear, or attempt-state mutation.
- Scoped API tokens receive generic, non-cacheable `403 FORBIDDEN` responses and audited `authz.human_principal_required` denials before those route handlers run.

## Verification

Dockerized focused Go tests:

```sh
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine sh -c 'gofmt -w internal/api/server.go internal/api/server_test.go internal/api/zone_change_set_test.go internal/api/provider_mutation_reconciliation_test.go && go test ./internal/api -run "Test(GenericDNSCRUDMutationsRejectMachinePrincipalBeforeStateChange|DNSMutationsRejectUnsupportedQueryBeforeMutation|ZoneChangeSetRejectsMachinePrincipalBeforeDesiredStateMutation|ZoneChangeSetAuthorizationPrecedesDecodeAndMutation|ZoneChangeSetReplacesCompleteRRsetAndFencesLegacyCRUD|ProviderMutationReconciliationRejectsMachinePrincipalBeforeAttemptMutation|ProviderMutationReconciliationRejectsUnsupportedQueryBeforeBodyDecode|ProviderMutationReconciliationMismatchStaysQuarantinedAndRedacted)" -count=1'
```

Result: pass.

## Remaining Gaps

- ACME DNS-01, HexShield application-record, workflow, direct DNS apply, Agent node-auth, and topology observer/check ingestion lanes are unchanged by this evidence.
- Production Agent-only cutover, PowerDNS/PostgreSQL runtime proof, independent authoritative observation, operator UAT, release, production, and GA remain open.
