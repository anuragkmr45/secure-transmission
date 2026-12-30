# Node Administration Human Principal Current Evidence

Commit under test: current worktree after `6458c957`.

## Scope

This is an HDNS-M4 security-lifecycle increment for public Manager node administration routes. It hardens node enrollment-token create/revoke, node identity update/disable, node desired-state set, and node desired-state delivery disposition against machine-principal execution.

This evidence does not change Agent node-auth routes such as enrollment, heartbeat, desired-state claim/renewal, preflight, config apply result, service health, or certificate renewal.

## Implemented Behavior

- `POST /api/v1/nodes/enrollment-tokens` still requires `nodes:enroll`, and now also requires a human user principal before raw enrollment-token generation or token persistence.
- `DELETE /api/v1/nodes/enrollment-tokens/{id}` still requires `nodes:enroll`, and now also requires a human user principal before token revocation.
- `PATCH /api/v1/nodes/{id}` still requires `nodes:write`, and now also requires a human user principal before node identity/status mutation.
- `POST /api/v1/nodes/{id}/disable` still requires `nodes:disable`, and now also requires a human user principal before node disablement.
- `POST /api/v1/nodes/{id}/desired-state` still requires `nodes:desired_state`, and now also requires a human user principal before desired-state signing, persistence, or delivery creation.
- `POST /api/v1/nodes/{id}/desired-state-deliveries/{taskId}/disposition` still requires `nodes:desired_state`, and now also requires a human user principal before dead-letter retry/supersede disposition.
- API tokens with broad node scopes receive generic, non-cacheable `403 FORBIDDEN` responses and audited `authz.human_principal_required` denials before those route handlers run.

## Verification

Dockerized focused Go tests:

```sh
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine sh -c 'gofmt -w internal/api/server.go internal/api/node_human_principal_test.go && go test ./internal/api -run "Test(NodeAdministrationMutationsRejectMachinePrincipalBeforeStateChange|NodeEnrollment|NodeDesiredStateDeadLetterOperations|NodeCertificate|AgentDesiredState|AgentApply|Activation)" -count=1'
```

Result: pass.

## Remaining Gaps

- No production node administration UAT.
- No production Agent fleet enrollment or certificate lifecycle acceptance.
- No production DNS publication/convergence proof from node desired-state changes.
- Agent node-auth automation lanes remain separate and must stay machine-usable.
