# Topology and Deployment Human Principal Current Evidence

Commit under test: current worktree after `d7844859`.

## Scope

This is an HDNS-M4 security-lifecycle increment for public Manager topology configuration and deployment mutation routes. It hardens deployment profile creation, deployment plan creation, plan simulation, plan acceptance, plan cancellation, topology site/cluster/pool configuration, topology apply, zone replication-policy update, and failover event recording against machine-principal execution.

This evidence does not cover read-only deployment/topology routes, validation or plan preview routes, observer evidence ingestion, replication health-check ingestion, production topology apply acceptance, production DNS convergence, or independent operator UAT.

## Implemented Behavior

- `POST /api/v1/deployments/profiles` still requires `deployments:write`, and now also requires a human user principal before profile creation.
- `POST /api/v1/deployments/plan` still requires `deployments:plan`, and now also requires a human user principal before deployment plan creation.
- `POST /api/v1/deployments/plans/{id}/simulate`, `/acceptance`, and `/cancel` still require their existing deployment permissions, and now also require a human user principal before plan status, simulation, acceptance, or cancellation updates.
- `POST /api/v1/topology/sites`, `PATCH /api/v1/topology/sites/{id}`, and `DELETE /api/v1/topology/sites/{id}` still require `topology:write`, and now also require a human user principal before topology site mutation.
- `POST /api/v1/topology/apply` still requires `topology:apply`, and now also requires a human user principal before topology version or node desired-state side effects.
- `POST /api/v1/topology/authoritative-clusters`, `/resolver-pools`, and `/edge-pools` still require `topology:write`, and now also require a human user principal before topology inventory mutation.
- `POST /api/v1/zones/{id}/replication-policy` still requires `topology:write`, and now also requires a human user principal before replication-policy mutation.
- `POST /api/v1/topology/failover/record-event` still requires `topology:failover`, and now also requires a human user principal before failover event recording.
- API tokens with broad deployment or topology scopes receive generic, non-cacheable `403 FORBIDDEN` responses and audited `authz.human_principal_required` denials before those route handlers run.

## Verification

Dockerized focused Go tests:

```sh
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine sh -c 'gofmt -w internal/api/server.go internal/api/deployment_test.go internal/api/topology_test.go && go test ./internal/api -run "Test(Deployment|Topology|ProductionTopologyApplyBlockedByDefault)" -count=1'
```

Result: pass.

## Remaining Gaps

- Observer evidence ingestion and replication health-check ingestion remain explicitly scoped automation surfaces, not broad topology configuration mutations covered by this evidence.
- No production topology apply or deployment acceptance proof.
- No production DNS publication/convergence proof from deployment/topology changes.
- No independent operator UAT or release acceptance.
