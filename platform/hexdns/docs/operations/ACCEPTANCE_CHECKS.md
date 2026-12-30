# Acceptance Checks

Slice 12 adds install/lab acceptance automation.

Manager API:

```bash
POST /api/v1/ops/acceptance/run
GET /api/v1/ops/acceptance/runs
GET /api/v1/ops/acceptance/runs/{id}
```

Scripts:

```bash
make lab-acceptance-smoke
make installer-acceptance-smoke
make lab-service-health-smoke
```

Acceptance checks verify Manager readiness, metrics availability, ops status, DNS provider health, support-bundle redaction policy, backup metadata readability, and dangerous-feature defaults. Lab DNS recursion blocking remains proven by `make lab-dns-smoke`.

`make lab-service-health-smoke` verifies staged config validation, reload-skipped default behavior, UDP/TCP DNS probes through dnsdist, external-name refusal, health-gate pass, and Manager-recorded validation/probe/health status. Installer acceptance reports service-health checks as dry-run warnings until a live node is enrolled.

Slice 14 adds optional HA acceptance evidence through:

```bash
make lab-ha-smoke
make lab-zone-replication-smoke
make lab-failover-smoke
```

These checks verify both site edges answer `repo.corp.internal.`, public recursion remains blocked, seeded primary/secondary SOA serials match, and dnsdist can use a remaining backend after a lab resolver stop. They are not a substitute for production anycast, VRRP, or TSIG-secured AXFR/IXFR validation.

# Slice 17 HA Acceptance

Production HA acceptance adds inventory validation, deployment plan simulation, TSIG custody checks, replication SLO checks, site resolver/edge DNS proof, failover dry-run output, and secret-redaction checks.

Run:

```bash
make installer-ha-acceptance-smoke
```

The HA acceptance path is dry-run safe and does not perform destructive installation or service reload.
