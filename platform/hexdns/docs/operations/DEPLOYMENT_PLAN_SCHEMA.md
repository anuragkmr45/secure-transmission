# Deployment Plan Schema

Deployment plans are Manager-side dry-run artifacts for production HA promotion.

## Main Fields

- `planNumber`: stable operator-visible plan number.
- `environment`: `lab`, `staging`, or `production`.
- `inventoryHash`: SHA-256 hash of the normalized inventory.
- `status`: `planned`, `blocked`, `simulated`, `accepted`, `cancelled`, or related lifecycle state.
- `risk`: aggregate deployment risk.
- `validationResult`: pass/warning/fail findings.
- `waves`: ordered rollout waves.
- `rollbackPlan`: reverse-wave rollback steps.
- `acceptanceGates`: checks required before production topology apply.
- `simulationResult`: dry-run result. No remote action is performed.

## Wave Order

1. Preflight and bundle verification.
2. Backup and support bundle evidence.
3. Topology, TSIG custody, and replication baseline.
4. Authoritative secondaries.
5. Resolver pool nodes, one at a time.
6. dnsdist edge nodes, one at a time.
7. Hidden primary.
8. Replication, failover, acceptance, and post-deployment support bundle.

## Secret Handling

Plans must not contain raw TSIG secrets, API tokens, node credentials, private keys, signing keys, database passwords, or certificate private keys.
