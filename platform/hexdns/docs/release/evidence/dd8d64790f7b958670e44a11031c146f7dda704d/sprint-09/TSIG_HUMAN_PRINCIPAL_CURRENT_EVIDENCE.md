# TSIG Human Principal Current Evidence

Commit under test: current worktree after `ab9c966f`.

## Scope

This is an HDNS-M4 security-lifecycle increment for TSIG secret mutations. It hardens Manager TSIG create, rotate, deprecate and revoke routes against machine-principal execution.

This evidence does not prove production TSIG custody, live key rotation across DNS servers, or operator UAT.

## Implemented Behavior

- `POST /api/v1/topology/tsig-keys` still requires `topology:tsig_write`, and now also requires a human user principal before the handler runs.
- `POST /api/v1/topology/tsig-keys/{id}/rotate` still requires `topology:tsig_write`, and now also requires a human user principal before replacement secret generation.
- `POST /api/v1/topology/tsig-keys/{id}/deprecate`, `POST /api/v1/topology/tsig-keys/{id}/revoke`, and `DELETE /api/v1/topology/tsig-keys/{id}` still require `topology:tsig_write`, and now also require a human user principal before key-status mutation.
- API tokens with `topology:tsig_write` receive generic `403 FORBIDDEN` responses and redacted `authz.human_principal_required` denial audits.
- Machine-principal TSIG requests are denied before key creation, replacement secret generation, or key-status mutation.

## Verification

Dockerized focused Go tests:

```sh
go test ./internal/api -run "TestTSIG(KeyResponsesAreRedacted|KeyMutationsRejectMachinePrincipalBeforeSecretMutation|CreateRejectsDuplicateJSONBeforeSecretStorage|KeyMutationsRejectUnsupportedQueryBeforeSecretMutation|EncryptionRequiredBlocksCreateWithoutManager|CreateStoresEncryptedWhenManagerEnabled)" -count=1
```

## Remaining Gaps

- No production TSIG key custody ceremony.
- No live multi-server TSIG rotation/overlap drill.
- No DNS transfer proof tied to a newly rotated production TSIG key.
- No independent operator UAT or release acceptance.
