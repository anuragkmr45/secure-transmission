# Workflow Human Principal Current Evidence

Commit under test: current worktree after `e3901343`.

## Scope

This is an HDNS-M4 security-lifecycle increment for public workflow mutation routes. It hardens Manager change-request create/update/submit/cancel, approve/reject, schedule/unschedule, execute/rollback, and run-due routes against machine-principal execution.

This evidence does not prove production workflow worker topology, independent operator UAT, or production DNS publication/convergence.

## Implemented Behavior

- `POST /api/v1/change-requests` and `PATCH /api/v1/change-requests/{id}` still require `requests:write`, and now also require a human user principal before handlers run.
- `POST /api/v1/change-requests/{id}/submit` and `/cancel` still require `requests:write`, and now also require a human user principal before state mutation.
- `POST /api/v1/change-requests/{id}/approve` and `/reject` still require `approvals:approve`, and now also require a human user principal before decision validation or mutation.
- `POST /api/v1/change-requests/{id}/schedule`, `/unschedule`, `/execute`, `/rollback`, and `POST /api/v1/change-requests/run-due` still require `dns:apply`, and now also require a human user principal before scheduling, execution, rollback, or due-run mutation.
- API tokens with broad workflow/DNS scopes receive generic `403 FORBIDDEN` responses and redacted `authz.human_principal_required` denial audits.
- Machine-principal workflow requests are denied before state changes, workflow decision side effects, DNS execution, rollback, or run-due side effects.
- Internal scheduler execution remains on its internal path and is not a public API-token workflow mutation lane.

## Verification

Dockerized focused Go tests:

```sh
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine sh -c 'gofmt -w internal/api/server.go internal/api/server_test.go internal/api/workflow_decision_security_test.go && go test ./internal/api -run "Test(WorkflowMutationsRejectMachinePrincipalBeforeStateChange|ChangeRequestSubmitApproveAndExecuteDisabledByDefault|ChangeRequestRequesterCannotApproveOwnRequest|ChangeRequestDecision|ScheduleAndUnscheduleChangeRequest|RunDueChangeRequests|WorkflowSchedule|WorkflowExecution|Rollback)" -count=1'
```

Result: pass.

## Remaining Gaps

- No production workflow worker topology proof.
- No production DNS publication/convergence proof for every workflow path.
- No independent operator UAT or release acceptance.
