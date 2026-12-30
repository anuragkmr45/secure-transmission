---
title: ACME DNS-01 live Agent HA notify and TTL evidence without rediscover
status: Review
owner: Security Engineer
---

# ACME DNS-01 Live Agent HA Notify And TTL Evidence Without Rediscover

## Scope

This evidence covers a bounded local HA lab smoke from the current worktree
after commit `5caf48ad`: a Manager durable ACME DNS-01 intent is compiled into
signed auth-primary desired state, delivered to a real `hexdns-agent poll-once`
over HTTPS/mTLS, applied through the Unix-socket `hexdns-zone-writer`, written
to the lab HA PowerDNS hidden primary, propagated to the lab HA secondary by a
successful PowerDNS primary notify API call and secondary AXFR, and observed
through direct secondary DNS plus both site dnsdist gateway ports.

Classification: `IMPLEMENTED_AND_RUNTIME_VERIFIED` for the local lab
Manager-to-Agent-to-zone-writer-to-HA-PowerDNS DNS-01 present and cleanup path,
including direct hidden-primary DNS, direct secondary DNS after notify/AXFR, and
site A/site B gateway observations. This supersedes the prior bounded HA smoke
evidence that still required a one-time secondary `pdns_control rediscover`.
It remains local lab evidence and does not prove production PostgreSQL/
PowerDNS, production dnsdist/VIP convergence, SecureCommKit/HexShield
certificate lifecycle automation, UAT, release, or GA.

## Verified Behavior

- `make lab-acme-dns01-agent-ha-smoke` starts lab Manager PostgreSQL, the HA
  PowerDNS hidden-primary database and authoritative server, the HA secondary
  database, HTTPS Manager API, a real Agent config, and the live Unix-socket
  zone-writer.
- The HA secondary authoritative daemon is intentionally started only after the
  per-run slave-zone row and TSIG transfer metadata exist in the secondary
  database.
- The Manager and zone-writer are pointed at the HA hidden primary with
  `HEXDNS_POWERDNS_API_URL=http://pdns-auth-ha-primary:8081`.
- The Manager records a durable ACME DNS-01 present intent without using the
  legacy Manager/provider mutation lane.
- A real `hexdns-agent poll-once` claims signed desired state over mTLS and
  applies the TXT proof through the live zone-writer gateway.
- The ACME TXT TTL used by the smoke is `30`.
- Direct hidden-primary DNS observes the ACME challenge TXT at SOA serial
  `2026072501`.
- The HA smoke requires the PowerDNS primary notify API call to succeed, then
  waits for the secondary database to receive SOA serial `2026072501` by AXFR.
- Direct secondary DNS observes the present TXT proof without forced
  `pdns_control retrieve`, secondary record clearing, zone rectify, secondary
  authoritative restart, or secondary `pdns_control rediscover`.
- Site A and site B dnsdist gateway ports observe the present TXT proof.
- Cleanup records a durable cleanup intent, compiles and applies cleanup
  desired state through the same Agent writer path, and direct hidden-primary
  DNS observes TXT absence at SOA serial `2026072502`.
- Cleanup propagation again uses successful primary notify plus secondary AXFR.
- Direct secondary DNS observes TXT absence after cleanup.
- Site A and site B dnsdist gateway ports observe TXT absence after waiting for
  the configured ACME TXT TTL window, without restarting Unbound or dnsdist.
- The Manager cleanup proof returns `cleanup_observed`.

## Verification

```text
bash -n scripts/dev/lab-acme-dns01-agent-writer-smoke.sh
make lab-acme-dns01-agent-ha-smoke
make lab-acme-dns01-agent-writer-smoke
```

All listed commands passed on 2026-07-25.

Retained machine-readable artifacts:

- `.hexdns-lab/acme-dns01-agent-writer-ha/smoke-observation.json`
- `.hexdns-lab/acme-dns01-agent-writer/smoke-observation.json`

The HA artifact schema is `hexdns-live-acme-dns01-agent-writer-ha-v1`; it
records `IMPLEMENTED_AND_RUNTIME_VERIFIED`, present SOA serial `2026072501`,
cleanup SOA serial `2026072502`, present and cleanup writer status
`succeeded`, Manager authoritative check success, direct hidden-primary TXT
absence after cleanup, secondary TXT absence after cleanup, site A/site B
gateway TXT absence after cleanup, `transferMode` =
`primary-notify-api-secondary-axfr`, and `cleanupCacheObservation` =
`natural-cache-expiry-no-restart`. Raw lab TXT proof material is intentionally
not repeated in this document.

## Limitations

This is local live Docker lab evidence for one HA PowerDNS path. The dynamic
zone secondary observation uses primary notify and secondary AXFR, with the
secondary authoritative daemon started after per-run slave-zone metadata is
inserted; it does not prove production dynamic-zone lifecycle behavior. The
gateway cleanup absence waits for the configured ACME TXT TTL instead of
restarting the lab resolver/gateway path, but it does not prove production cache
behavior. This evidence does not prove production PostgreSQL or production
PowerDNS operation, production dnsdist/VIP convergence, independent production
authoritative observation, SecureCommKit/HexShield certificate lifecycle
automation, UAT, release, or GA.
