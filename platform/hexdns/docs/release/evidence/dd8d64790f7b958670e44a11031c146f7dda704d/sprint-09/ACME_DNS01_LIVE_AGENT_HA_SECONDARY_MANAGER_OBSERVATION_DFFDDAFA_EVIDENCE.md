---
title: ACME DNS-01 live Agent HA secondary Manager observation evidence
status: Review
owner: Security Engineer
---

# ACME DNS-01 Live Agent HA Secondary Manager Observation Evidence

## Scope

This evidence covers a bounded local HA lab smoke from the current worktree
after commit `dffddafa`: the live ACME DNS-01 Agent writer path still records a
Manager durable intent, compiles signed auth-primary desired state, delivers it
to a real `hexdns-agent poll-once` over HTTPS/mTLS, applies through the
Unix-socket `hexdns-zone-writer`, mutates the HA PowerDNS hidden primary,
propagates to the HA secondary with a successful PowerDNS primary notify API
call and secondary AXFR, and observes present/cleanup state through direct
secondary DNS plus both site dnsdist gateway ports.

This increment changes the Manager ACME authoritative proof in HA mode: the
Manager is configured with `HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER` =
`pdns-auth-ha-secondary`, so public ACME check and cleanup-observed calls prove
against the transferred HA secondary rather than the hidden primary.

Classification: `IMPLEMENTED_AND_RUNTIME_VERIFIED` for the local lab
Manager-to-Agent-to-zone-writer-to-HA-PowerDNS DNS-01 present and cleanup path,
including Manager authoritative observation through the HA secondary. This
remains local lab evidence and does not prove production PostgreSQL/PowerDNS,
production dnsdist/VIP convergence, SecureCommKit/HexShield certificate
lifecycle automation, UAT, release, or GA.

## Verified Behavior

- `make lab-acme-dns01-agent-ha-smoke` starts lab Manager PostgreSQL, the HA
  PowerDNS hidden-primary database and authoritative server, the HA secondary
  database, HTTPS Manager API, a real Agent config, and the live Unix-socket
  zone-writer.
- The HA secondary authoritative daemon starts after the per-run slave-zone row
  and TSIG transfer metadata exist in the secondary database.
- The Manager and zone-writer mutate/read back the HA hidden primary through
  `HEXDNS_POWERDNS_API_URL=http://pdns-auth-ha-primary:8081`.
- The Manager ACME authoritative proof target in HA mode is
  `pdns-auth-ha-secondary`, not `pdns-auth-ha-primary`.
- The Manager records a durable ACME DNS-01 present intent without using the
  legacy Manager/provider mutation lane.
- A real `hexdns-agent poll-once` claims signed desired state over mTLS and
  applies the TXT proof through the live zone-writer gateway.
- Direct hidden-primary DNS observes the ACME challenge TXT at SOA serial
  `2026072501`.
- The smoke requires the PowerDNS primary notify API call to succeed and waits
  for the secondary database to receive SOA serial `2026072501` by AXFR.
- Direct secondary DNS observes the present TXT proof.
- Site A and site B dnsdist gateway ports observe the present TXT proof.
- The public Manager ACME check returns propagated only after querying
  `pdns-auth-ha-secondary`.
- Cleanup records a durable cleanup intent, compiles and applies cleanup
  desired state through the same Agent writer path, and direct hidden-primary
  DNS observes TXT absence at SOA serial `2026072502`.
- Cleanup propagation again uses successful primary notify plus secondary AXFR.
- Direct secondary DNS observes TXT absence after cleanup.
- Site A and site B dnsdist gateway ports observe TXT absence after waiting for
  the configured ACME TXT TTL window, without restarting Unbound or dnsdist.
- The public Manager cleanup proof returns `cleanup_observed` while targeting
  `pdns-auth-ha-secondary`.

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
`succeeded`, `managerAuthoritativeCheckTarget` =
`pdns-auth-ha-secondary`, `managerAuthoritativeCleanupTarget` =
`pdns-auth-ha-secondary`, secondary TXT absence after cleanup, site A/site B
gateway TXT absence after cleanup, `transferMode` =
`primary-notify-api-secondary-axfr`, and `cleanupCacheObservation` =
`natural-cache-expiry-no-restart`. Raw lab TXT proof material is intentionally
not repeated in this document.

## Limitations

This is local live Docker lab evidence for one HA PowerDNS path. It proves the
Manager ACME authoritative check can use the transferred HA secondary in this
lab; it does not prove an independent production observer or production
dnsdist/VIP behavior. The dynamic-zone secondary observation uses primary
notify and secondary AXFR, with the secondary authoritative daemon started
after per-run slave-zone metadata is inserted; it does not prove production
dynamic-zone lifecycle behavior. The gateway cleanup absence waits for the
configured ACME TXT TTL instead of restarting the lab resolver/gateway path, but
it does not prove production cache behavior. This evidence does not prove
production PostgreSQL or production PowerDNS operation, production dnsdist/VIP
convergence, SecureCommKit/HexShield certificate lifecycle automation, UAT,
release, or GA.
