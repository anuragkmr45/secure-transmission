# Failover Runbook

Slice 14 supports failover planning, simulation, event recording, and HA lab smoke tests. It does not implement BGP anycast, VRRP, or automatic production failover orchestration.

## Planning

Use the Manager API:

```bash
POST /api/v1/topology/failover/plan
POST /api/v1/topology/failover/simulate
```

These endpoints require `topology:read` and do not mutate DNS services.

## Event Recording

Use:

```bash
POST /api/v1/topology/failover/record-event
```

This requires `topology:failover`, an `Idempotency-Key`, and writes an audit event.

## Lab Proof

`make lab-failover-smoke` verifies normal resolution, stops the hidden primary authoritative backend, confirms the transferred secondary still answers, confirms Site A dnsdist can still resolve through the secondary path, verifies external recursion remains blocked, and restores the stopped container.

HA upgrade/rollback planning commands:

```bash
make installer-ha-upgrade-plan-smoke
make installer-ha-rollback-plan-smoke
```

These commands emit dry-run sequencing only. They do not restart services or mutate the lab.

## Production Notes

- Failover runbooks must confirm which nodes are authoritative, recursive, and edge before any operator action.
- Production automatic failover and traffic steering policy remain open decisions.
- Service reload remains agent-controlled and disabled by default unless explicitly configured.
