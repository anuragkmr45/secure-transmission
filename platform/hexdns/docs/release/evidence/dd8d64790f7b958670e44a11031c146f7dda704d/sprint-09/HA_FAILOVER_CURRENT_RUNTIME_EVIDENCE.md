---
title: Current HA failover runtime smoke
status: current-source runtime evidence
source_sha: b8e51220e9149bf70460d7a392847ab59cb1fa93
scope: HA authoritative transfer continuity and site resolver/gateway behavior during backend loss
owner_role: QA Engineer
last_reviewed_sha: b8e51220e9149bf70460d7a392847ab59cb1fa93
last_reviewed_date: 2026-07-27
related_requirements: GA-DNS-004;NFR-MAT-005
related_adrs: ADR-0028
---

# Current HA Failover Runtime Smoke

## Result

`make lab-failover-smoke` passed at committed source
`b8e51220e9149bf70460d7a392847ab59cb1fa93`.

The smoke starts the HA PowerDNS authoritative topology, site A and site B
resolvers, and site A dnsdist gateway. It proves the site A dnsdist path can
resolve the lab-owned `repo.corp.internal.` record before backend loss, while
the hidden primary and first secondary are stopped, and again after those
backends are restored.

## Runtime Facts

Observed command output retained these facts:

- normal site A dnsdist path returned `10.20.4.11` for
  `repo.corp.internal.`
- hidden primary `pdns-auth-ha-primary` and secondary 1
  `pdns-auth-ha-secondary` were stopped during the failover window
- secondary 2 authoritative service answered `repo.corp.internal.` with
  `10.20.4.11` after primary and secondary 1 were unavailable
- site A dnsdist path using transferred secondary 2 returned `10.20.4.11`
- external `example.com` lookup through the lab resolver path did not return
  public A data and was refused/blocked by the airgapped resolver policy
- after backend restore, the site A dnsdist path again returned `10.20.4.11`
- the smoke ended with `lab-failover-smoke: PASS`

The run is source-bound to the current Docker lab scripts and Compose topology;
no runtime artifact files were produced by this smoke.

## Cleanup

After preserving this evidence summary, `make lab-down` removed the run-owned
HA lab containers and `lab_lab` network. The remaining named volumes
`lab_pdns-ha-primary-db-data`, `lab_pdns-ha-secondary-db-data`, and
`lab_pdns-ha-secondary-2-db-data` were removed explicitly. The transient
`.hexdns-lab/ha-transfer/tsig-secret` scratch file and empty directories were
deleted.

Post-cleanup audits found no project-scoped lab/HexDNS containers, volumes or
images, and no audited transient workspace artifacts.

## Scope Limits

This is bounded same-daemon ARM64 Docker lab evidence. It proves lab
authoritative transfer/failover continuity and airgapped resolver blocking
during loss of the hidden primary and first secondary; it is not production
multi-host failover, production VIP/load-balancer proof, production
PostgreSQL/PowerDNS proof, clean-target `HDNS-T0398`, independent UAT, release,
or GA evidence.
