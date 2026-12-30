---
title: Current HA observed-state runtime smoke
status: current-source runtime evidence
source_sha: 9da32f65a933e91c6b0f24794d8602079ab2dacb
scope: DNS-query observed-state artifact across hidden primary, two secondaries, site authoritative VIPs, and site resolvers
owner_role: QA Engineer
last_reviewed_sha: 9da32f65a933e91c6b0f24794d8602079ab2dacb
last_reviewed_date: 2026-07-27
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/OBSERVED_STATE_FRESHNESS_OBSERVABILITY_CURRENT_EVIDENCE.md
related_requirements: GA-DNS-004;NFR-MAT-005
related_adrs: ADR-0028
---

# Current HA Observed-State Runtime Smoke

## Result

`make lab-observed-state-smoke` passed at committed source
`9da32f65a933e91c6b0f24794d8602079ab2dacb`.

The smoke created a live A record in the HA lab primary, notified/transferred it
to both PowerDNS secondaries, started site A/B gateway and resolver paths, and
wrote a DNS-query based observed-state artifact to the transient path
`.hexdns-lab/observed-state/observed-state.json`.

The artifact SHA-256 before cleanup was
`578708e487164ede8d096fc42375932d5acd2f0a65176f0b770c5fb73de53756`.

## Runtime Facts

Observation summary:

- schemaVersion: `hexdns-observed-state-v1`
- zone: `corp.internal.`
- fqdn: `observed-state-1785157425.corp.internal.`
- recordType: `A`
- expectedRRset: `10.20.4.99`
- expectedTTL: `300`
- observedTTL min/max: `300` / `300`
- soaSerial: `2026060702`
- convergenceState: `CONVERGED`
- driftState: `NONE`
- secondaryTransferState: `CONVERGED`
- dnsdistVipResult: `MATCHED`
- resolverResult: `MATCHED`

The artifact retained nine DNS-query observations, all with `rcode=NOERROR`,
`rrsetState=MATCHED`, `soaSerialState=MATCHED`, `secondaryTransferState=MATCHED`,
`dnsdistVipResult=MATCHED`, `resolverResult=MATCHED`, and `driftState=NONE`:

- hidden-primary, UDP port `1155`
- secondary-1, UDP port `1255`
- secondary-2, UDP port `1355`
- site-a-authoritative-vip-udp, UDP port `1153`
- site-a-authoritative-vip-tcp, TCP port `1153`
- site-b-authoritative-vip-udp, UDP port `1253`
- site-b-authoritative-vip-tcp, TCP port `1253`
- site-a-resolver, UDP port `1154`
- site-b-resolver, UDP port `1254`

## Cleanup

After preserving this evidence summary, `make lab-down` removed the run-owned
HA containers and `lab_lab` network. The remaining named volumes
`lab_pdns-ha-primary-db-data`, `lab_pdns-ha-secondary-db-data`, and
`lab_pdns-ha-secondary-2-db-data` were removed explicitly, and transient
`.hexdns-lab` files were deleted. Post-cleanup audits found no project-scoped
lab/HexDNS containers, volumes or images.

## Scope Limits

This is bounded same-daemon ARM64 Docker lab evidence. It proves the current lab
observed-state artifact generation path across DNS-query sources; it is not
Manager/provider read-back, production observer infrastructure, production
DNS/VIP convergence, production PostgreSQL/PowerDNS proof, clean-target
`HDNS-T0398`, independent UAT, release, or GA evidence.
