---
title: Current-head Docker-first regression at 9f23acd
status: evidence
scope: Manager/Agent suites, DNS data path, workflow, secure Agent, service health, HA DNS, scheduler QA, and cleanup
owner_role: QA Lead
last_reviewed_sha: 9f23acd47b6448c49ce0284837cdc401feb3eb41
last_reviewed_date: 2026-07-20
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/DIRECT_DNS_APPLY_AGENT_FENCE_9C1E03A_EVIDENCE.md
related_requirements: GA-OPS-001;GA-MAT-010;NFR-AIR-001;TRD-TEST-003
related_adrs: ADR-0007;ADR-0027;ADR-0023;ADR-0024
---

# Current-head Docker-first regression

## Result

The supported sequence passed at committed source
`9f23acd47b6448c49ce0284837cdc401feb3eb41`:

```text
make lab-up
make test-regression
make lab-down
```

Evidence:

- Manager and Agent Go suites: pass
- API contract fixtures: pass (`18` verified fixtures)
- PowerDNS authoritative, Unbound stub, and dnsdist UDP/TCP paths: pass
- External recursion refusal: pass
- Manager PowerDNS provider create/read/delete and direct authoritative read-back: pass
- Governed workflow publication and decision-key reuse denial: pass
- Secure Agent enrollment, signed desired state, lease renewal, and health-gated apply: pass
- Service-health restart/idempotent delivery and mismatched-report rejection: pass
- Two-site HA DNS paths, topology health, and replication status: pass
- Scheduler QA: `61/61` across `41` migrations
- Retained scheduler evidence:
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-9f23acd4-1784550401-64648.json`
- Scheduler evidence SHA-256:
  `e6b8c9230ae979dd717635fb4ede64ff8b839e224dcf82eb59f2e0e51f281d97`

The exact supported teardown removed the lab containers and `lab_lab`
network. The isolated scheduler project also reported zero containers,
volumes, and networks, with unchanged source.

## Environment notes

This run used the approved linux/arm64 PostgreSQL, Manager, and QA fixtures on
Docker Engine `29.5.3`. The lab emitted the known warning that Unbound and HA
Unbound use a linux/amd64 image under emulation on the ARM64 host. The run is
therefore current-daemon laboratory evidence, not clean-target ARM64 evidence.

## Scope limits

The regression does not prove Agent-only PowerDNS writer ownership, a
PowerDNS-enforced renewable writer lease or epoch promotion, independent DNS
observation, rollback-resistant state, database failover/PITR, production PKI
or workload-certificate lifecycle, broad role UAT, clean-target
`HDNS-T0398`, release provenance, or GA readiness. The application/workload
certificate issuance, installation, renewal, and revocation boundary remains
the approved site PKI/SecureCommKit/HexShield trust plane; HexDNS's ACME lane
only publishes authorized DNS-01 proof.
