# Ops Acceptance Human Principal Current Evidence

Commit under test: current worktree after `e324401b`.

## Scope

This is an HDNS-M4 security-lifecycle increment for the public operations acceptance-run mutation. It hardens `POST /api/v1/ops/acceptance/run` against machine-principal execution.

This evidence does not change read-only operations status, diagnostics, metrics, alerts, or acceptance-run inventory routes.

## Implemented Behavior

- `POST /api/v1/ops/acceptance/run` still requires `ops:write`, and now also requires a human user principal before acceptance checks run, artifacts are written, acceptance-run metadata is persisted, or route-handler audit is appended.
- Scoped API tokens receive generic, non-cacheable `403 FORBIDDEN` responses and audited `authz.human_principal_required` denials before the route handler runs.

## Verification

Dockerized focused Go tests:

```sh
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine sh -c 'gofmt -w internal/api/server.go internal/api/ops_test.go && go test ./internal/api -run "Test(AcceptanceRunRejectsMachinePrincipalBeforeRunPersistence|AcceptanceRunPersists|OpsReadEndpointsRejectRequestBodies|OpsStatusAndDiagnosticsRedact|OpsStatusRequiresPermission|MetricsEndpointRendersPrometheus)" -count=1'
```

Result: pass.

## Remaining Gaps

- Read-only operations status, diagnostics, metrics, alerts, and acceptance-run inventory routes are unchanged.
- Production acceptance, UAT, clean-target T0398, release, production, and GA remain open.
