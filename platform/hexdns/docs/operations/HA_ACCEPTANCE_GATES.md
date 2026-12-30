# HA Acceptance Gates

Slice 17 acceptance gates are designed for dry-run and install-time validation.

Required production gates include:

- inventory validation passes
- offline bundle verification passes
- required image/package mirror inputs are accounted for
- Manager readiness and metrics are available
- agents are reachable or clearly reported as pending
- TSIG custody status is acceptable
- replication SLO is healthy or explicitly documented
- SOA serials match between primary and secondaries
- secondary authoritative service answers
- site A and site B resolver/edge paths answer internal records
- external recursion remains blocked
- backup is recent
- support bundle can be generated
- critical alerts are absent or documented
- diagnostics and support bundles contain no raw secrets

Run:

```bash
make installer-ha-acceptance-smoke
make lab-production-ha-validation-smoke
make lab-deployment-plan-smoke
make lab-ha-runbook-smoke
```

Acceptance scripts do not perform destructive installation or service reload in Slice 17.
