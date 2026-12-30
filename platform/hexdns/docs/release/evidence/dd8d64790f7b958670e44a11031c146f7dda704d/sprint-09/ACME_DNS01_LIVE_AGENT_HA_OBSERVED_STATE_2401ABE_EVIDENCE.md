---
title: ACME DNS-01 live Agent HA observed-state persistence evidence
status: Review
owner: Security Engineer
---

# ACME DNS-01 Live Agent HA Observed-State Persistence Evidence

## Scope

This evidence covers a bounded local HA lab smoke from the current worktree
after commit `2401abe3`. The live ACME DNS-01 Agent writer path still records a
Manager durable intent, compiles signed auth-primary desired state, delivers it
to a real `hexdns-agent poll-once` over HTTPS/mTLS, applies through the
Unix-socket `hexdns-zone-writer`, mutates the HA PowerDNS hidden primary,
propagates to the HA secondary with a successful PowerDNS primary notify API
call and secondary AXFR, and observes the present TXT RRset through direct
hidden-primary DNS, direct secondary DNS, and site A/site B dnsdist gateway
ports.

This increment persists the HA present TXT observations through the existing
Manager observed-state contract. The smoke builds a `hexdns-observed-state-v1`
artifact, posts it to `POST /api/v1/zones/{id}/observed-state`, and verifies
the newest `GET /api/v1/zones/{id}/observed-state/history` entry retains the
same ACME challenge FQDN, TXT RRset, and all six observation sources.

Classification: `IMPLEMENTED_AND_RUNTIME_VERIFIED` for local lab persistence
of the ACME DNS-01 HA present TXT observation through the Manager observed-state
API/store/history model. This remains local lab evidence and does not prove
production PostgreSQL/PowerDNS, production dnsdist/VIP convergence,
SecureCommKit/HexShield certificate lifecycle automation, UAT, release, or GA.

## Verified Behavior

- `make lab-acme-dns01-agent-ha-smoke` starts lab Manager PostgreSQL, HA
  PowerDNS hidden-primary and secondary databases, HTTPS Manager API, a real
  Agent config, and the live Unix-socket zone-writer.
- The Agent writer publishes the ACME challenge TXT proof to the hidden primary
  at SOA serial `2026072501`.
- Successful PowerDNS primary notify plus secondary AXFR converges the HA
  secondary to SOA serial `2026072501`.
- Direct hidden-primary DNS, direct secondary DNS, site A dnsdist UDP/TCP, and
  site B dnsdist UDP/TCP all observe the complete TXT RRset with TTL `30`.
- The smoke posts a Manager observed-state artifact with `convergenceState` =
  `CONVERGED`, `driftState` = `NONE`, `secondaryTransferState` = `CONVERGED`,
  and `dnsdistVipResult` = `MATCHED`.
- The Manager returns observed-state ID
  `f7daa7b8-9ed2-4b75-b858-8845f3558c4a` for zone ID
  `f44fb7d6-b9da-4ffc-bd31-ff00b7a534f2`.
- The per-zone observed-state history readback returns that ID as the newest
  entry and retains all required observation sources:
  `hidden-primary`, `secondary-1`, `site-a-authoritative-vip-udp`,
  `site-a-authoritative-vip-tcp`, `site-b-authoritative-vip-udp`, and
  `site-b-authoritative-vip-tcp`.
- Cleanup remains verified by the HA smoke JSON, direct secondary DNS absence,
  site A/site B gateway absence after the configured TTL window, and Manager
  `cleanup_observed` proof against `pdns-auth-ha-secondary`.

## Verification

```text
bash -n scripts/dev/lab-acme-dns01-agent-writer-smoke.sh
make lab-acme-dns01-agent-ha-smoke
make lab-acme-dns01-agent-writer-smoke
make contract-check-strict
```

All listed commands passed on 2026-07-25.

Retained machine-readable artifacts:

- `.hexdns-lab/acme-dns01-agent-writer-ha/smoke-observation.json`
- `.hexdns-lab/acme-dns01-agent-writer-ha/observed-state-present-artifact.json`
- `.hexdns-lab/acme-dns01-agent-writer-ha/observed-state-present-response.json`
- `.hexdns-lab/acme-dns01-agent-writer-ha/observed-state-history.json`
- `.hexdns-lab/acme-dns01-agent-writer/smoke-observation.json`

The HA smoke artifact schema is `hexdns-live-acme-dns01-agent-writer-ha-v1`;
it records `IMPLEMENTED_AND_RUNTIME_VERIFIED`, present SOA serial
`2026072501`, cleanup SOA serial `2026072502`, present/cleanup writer status
`succeeded`, `managerAuthoritativeCheckTarget` =
`pdns-auth-ha-secondary`, `presentObservedStateHistoryMatched` = `true`,
`transferMode` = `primary-notify-api-secondary-axfr`, and
`cleanupCacheObservation` = `natural-cache-expiry-no-restart`.

## Limitations

This is local live Docker lab evidence for one HA PowerDNS path. It proves the
ACME DNS-01 present RRset can be recorded in the Manager observed-state model;
it does not make cleanup absence an observed-state record because the current
`hexdns-observed-state-v1` validator requires non-empty
`completeObservedRRset` observations. Cleanup absence remains represented by
the smoke JSON and Manager ACME cleanup proof.

This does not prove an independent production observer or production dnsdist/VIP
behavior. The dynamic-zone secondary observation uses primary notify and
secondary AXFR, with the secondary authoritative daemon started after per-run
slave-zone metadata is inserted; it does not prove production dynamic-zone
lifecycle behavior. This evidence does not prove production PostgreSQL or
production PowerDNS operation, production dnsdist/VIP convergence,
SecureCommKit/HexShield certificate lifecycle automation, UAT, release, or GA.
