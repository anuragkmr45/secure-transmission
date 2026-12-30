---
title: Current-source AXFR and TSIG transfer smoke
status: bounded-runtime-evidence
scope: PowerDNS primary/secondary AXFR convergence and TSIG transfer authorization
owner_role: DNS Engineer
last_reviewed_sha: 0c47e52
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [TRD-DNS-005, NFR-SEC-008]
related_adrs: [ADR-0021, ADR-0030]
---

# Current-source AXFR and TSIG transfer smoke

## Outcome

Two supported HA transfer smokes passed against the current source:

- `make lab-zone-replication-smoke` started the secondary without zone records,
  completed the initial AXFR, changed the primary, and observed the new record
  and incremented SOA serial on the secondary.
- `make lab-tsig-transfer-smoke` proved the configured TSIG allowed transfer,
  while no-key and wrong-key AXFR attempts did not expose zone records.
- `make lab-ixfr-smoke` returned `IXFR_PROVEN` for the current lab's
  IXFR-style request at the updated SOA serial.

## Evidence

Evidence:

- `scripts/dev/lib/lab-ha-transfer.sh:1-106` — configures the lab TSIG key,
  PowerDNS metadata, transfer policy, and transfer trigger.
- `scripts/dev/lab-zone-replication-smoke.sh:35-72` — proves initial AXFR,
  primary update, secondary record convergence, and SOA serial advancement.
- `scripts/dev/lab-tsig-transfer-smoke.sh:25-55` — proves correct-key
  transfer and no-key/wrong-key denial.
- `deploy/lab/ha/` — current primary/secondary PowerDNS and transfer
  configuration.

## Verification

- `make lab-zone-replication-smoke` — pass; secondary converged through AXFR
  from serial `2026060701` to `2026060702`.
- `make lab-tsig-transfer-smoke` — pass; correct TSIG transfer succeeded and
  no-key/wrong-key AXFR exposed no zone records.
- `make lab-ixfr-smoke` — pass; the primary answered an IXFR-style request for
  `corp.internal.` at serial `2026060702`.
- `make lab-down` — pass; HA transfer containers and network were removed.

## Boundary and remaining qualification

This is bounded laboratory transfer evidence. It does not prove IXFR
convergence under packet loss or restart, production TSIG key custody/rotation,
transfer network isolation, hidden-primary query exclusion, fenced promotion,
multi-node failover, DNSSEC rollover, Agent-only writer ownership, independent
observation, UAT, or production acceptance. Product, release, production, and
GA remain **NO-GO / UNVERIFIED**.
