---
title: Current-source HA DNS smoke
status: bounded-runtime-evidence
scope: Two-site authoritative/resolver/edge paths and Manager topology/replication status
owner_role: Platform Engineer
last_reviewed_sha: 385ae8b
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [TRD-TOPO-001, TRD-TOPO-002, NFR-REC-001]
related_adrs: [ADR-0021, ADR-0024]
---

# Current-source HA DNS smoke

## Outcome

`make lab-ha-smoke` passed the repository's two-site laboratory topology. Both
site-A and site-B dnsdist paths returned the seeded authoritative answer over
UDP and TCP, and the Manager topology-health and replication-status endpoints
responded after the HA services and isolated primary/secondary PostgreSQL
databases started.

## Evidence

Evidence:

- `scripts/dev/lab-ha-smoke.sh:1-80` — defines the two-site loopback probes and
  strict external-query refusal checks.
- `scripts/dev/lib/lab-ha-transfer.sh` — starts the isolated HA authoritative,
  resolver, edge, and Manager dependencies.
- `scripts/dev/lab-ha-smoke.sh:200-330` — checks both site paths and Manager
  topology/replication status.
- `deploy/lab/ha/` — current site-A/site-B authoritative, Unbound, and dnsdist
  configuration.

## Verification

- `make lab-ha-smoke` — pass; site-A/site-B UDP/TCP paths, topology health, and
  replication status all responded.
- `make lab-down` — pass; HA and base lab containers and network were removed.

The lab emitted the expected linux/amd64 Unbound-on-linux/arm64 warnings.

## Boundary and remaining qualification

This is bounded lab topology evidence. It does not prove a production
failover SLO, fenced promotion, hidden-primary query exclusion, authenticated
AXFR/IXFR convergence under failure, Manager/database failover, DNSSEC
rollover, Agent-only writer ownership, independent observation, UAT, or
production acceptance. Product, release, production, and GA remain
**NO-GO / UNVERIFIED**.
