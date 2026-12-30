# HA Upgrade Runbook

Slice 16 provides dry-run planning for HA installs, upgrades, and rollbacks.

## Dry-Run Commands

```bash
make installer-ha-plan-smoke
make installer-ha-upgrade-plan-smoke
make installer-ha-rollback-plan-smoke
```

## Upgrade Order

1. Verify a recent backup and support bundle.
2. Verify topology health and replication SLO.
3. Upgrade authoritative secondaries one at a time.
4. Verify AXFR/TSIG transfer and SOA serial match.
5. Upgrade resolver pool nodes one at a time.
6. Verify DNS probes.
7. Upgrade dnsdist edge nodes one at a time.
8. Upgrade hidden primary last.
9. Run acceptance checks.

## Rollback Order

Rollback reverses changed nodes, verifies last-known-good config, runs DNS probes, checks replication SLO, and generates a support bundle.

These scripts do not perform production mutation in Slice 16.

## Slice 17 Deployment Plans

Slice 17 promotes the dry-run sequence into Manager deployment plans. A valid production plan includes rollout waves for preflight, backup/support evidence, topology validation, authoritative secondaries, resolver pools, edge pools, hidden primary, replication verification, failover simulation, acceptance checks, and a post-deployment support bundle.

Run:

```bash
make lab-deployment-plan-smoke
make lab-ha-runbook-smoke
```

Simulation marks steps as simulated only. Real remote upgrade execution remains out of scope.
