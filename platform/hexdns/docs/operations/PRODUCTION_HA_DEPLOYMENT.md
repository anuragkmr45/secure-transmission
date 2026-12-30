# Production HA Deployment

Slice 17 adds production-style validation, planning, simulation, and acceptance gates for HA DNS deployments. It is not a remote orchestrator.

## Inventory

Use these examples as starting points:

```bash
examples/topology/production-single-site-ha.yaml
examples/topology/production-two-site-ha.yaml
examples/topology/production-hidden-primary.yaml
examples/topology/production-upgrade-scenario.yaml
```

Validate an inventory locally:

```bash
scripts/airgap/installer/validate-ha-inventory.sh --inventory examples/topology/production-two-site-ha.yaml
```

Production validation fails for unsafe conditions such as a missing hidden primary, fewer than two authoritative servers, fewer than two resolvers per production site, open resolver CIDRs, missing TSIG policy, unencrypted TSIG custody, missing backup/support/acceptance gates, host port 53 without explicit approval, and missing rollback policy.

## Manager API Flow

```bash
curl -sS -X POST "$MANAGER/api/v1/deployments/validate" \
  -H "Authorization: Bearer $TOKEN" \
  -d @inventory.json

curl -sS -X POST "$MANAGER/api/v1/deployments/plan" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Idempotency-Key: deploy-plan-001" \
  -d @inventory.json

curl -sS -X POST "$MANAGER/api/v1/deployments/plans/$PLAN_ID/simulate" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Idempotency-Key: deploy-sim-001"
```

Plan output is redacted and contains rollout waves only. It does not include raw TSIG secrets or credentials.

## Topology Apply

Production topology apply is disabled by default:

```bash
HEXDNS_ENABLE_TOPOLOGY_APPLY=false
HEXDNS_ENABLE_PRODUCTION_TOPOLOGY_APPLY=false
HEXDNS_REQUIRE_DEPLOYMENT_PLAN_FOR_TOPOLOGY_APPLY=true
HEXDNS_REQUIRE_ACCEPTANCE_FOR_DEPLOYMENT=true
```

When enabled for controlled testing, production topology apply requires a validated and accepted deployment plan. It writes desired state for agents and does not directly reload DNS services.

## Runbook Dry Runs

```bash
scripts/airgap/installer/ha-preflight.sh --inventory examples/topology/production-two-site-ha.yaml
scripts/airgap/installer/ha-replication-drill.sh --inventory examples/topology/production-two-site-ha.yaml
scripts/airgap/installer/ha-failover-drill.sh --inventory examples/topology/production-two-site-ha.yaml
scripts/airgap/installer/ha-cutover-plan.sh --inventory examples/topology/production-two-site-ha.yaml
scripts/airgap/installer/ha-acceptance.sh --inventory examples/topology/production-two-site-ha.yaml
```

All scripts are dry-run foundations in Slice 17.
