---
title: ACME DNS-01 live Agent HA smoke evidence
status: Review
owner: Security Engineer
---

# ACME DNS-01 Live Agent HA Smoke

## Scope

This evidence covers a bounded local HA lab smoke added after commit
`d6814815`: a Manager durable ACME DNS-01 intent is compiled into signed
auth-primary desired state, delivered to a real `hexdns-agent poll-once`,
applied through the Unix-socket `hexdns-zone-writer`, written to the lab HA
PowerDNS hidden primary, transferred to the lab HA secondary with PowerDNS
AXFR, and observed through direct secondary DNS plus both site dnsdist gateway
ports.

Classification: `IMPLEMENTED_AND_RUNTIME_VERIFIED` for the local lab
Manager-to-Agent-to-zone-writer-to-HA-PowerDNS DNS-01 present and cleanup path,
including direct hidden-primary DNS, direct secondary DNS after AXFR, and site
A/site B gateway observations. This does not prove production dnsdist/VIP
convergence or UAT.

## Verified Behavior

- `make lab-acme-dns01-agent-ha-smoke` starts lab Manager PostgreSQL, the HA
  PowerDNS hidden-primary and secondary databases, HA authoritative servers,
  HTTPS Manager API, a real Agent config, and the live Unix-socket zone-writer.
- The Manager and zone-writer are pointed at the HA hidden primary with
  `HEXDNS_POWERDNS_API_URL=http://pdns-auth-ha-primary:8081`.
- The Manager records a durable ACME DNS-01 present intent without using the
  legacy Manager/provider mutation lane.
- A real `hexdns-agent poll-once` claims signed desired state over mTLS and
  applies the TXT proof through the live zone-writer gateway.
- Direct hidden-primary DNS observes the ACME challenge TXT at SOA serial
  `4100000001`.
- The smoke configures TSIG for the dynamic lab zone, forces a fresh PowerDNS
  AXFR snapshot into the secondary, verifies the secondary DB SOA serial,
  rectifies the zone, refreshes the secondary authoritative process, and then
  observes the TXT proof by direct DNS on port `1255`.
- Site A and site B dnsdist gateway ports observe the present TXT proof after
  the secondary transfer.
- Cleanup records a durable cleanup intent, compiles and applies cleanup
  desired state through the same Agent writer path, and direct hidden-primary
  DNS observes TXT absence at SOA serial `4100000002`.
- A second fresh AXFR snapshot to the secondary observes cleanup absence on the
  secondary, and site A/site B gateway ports observe absence after the lab
  resolver/gateway path is restarted to clear positive-cache state.
- The Manager cleanup proof returns `cleanup_observed`.

## Runtime Corrections Exercised

- The lab Manager compose service now accepts `HEXDNS_POWERDNS_API_URL` as an
  environment override, allowing bounded HA smokes to point the provider path
  at `pdns-auth-ha-primary` without changing the default non-HA lab behavior.
- The live ACME Agent writer smoke now has an HA mode that reuses the same
  Manager, Agent, writer, and ACME intent lifecycle while adding secondary and
  gateway DNS observations.
- For dynamically created lab zones, the HA smoke treats each present/cleanup
  observation as a fresh full AXFR snapshot, normalizes duplicate terminal SOA
  rows produced by repeated lab transfers, rectifies the zone, and refreshes
  the secondary authoritative service before serving assertions.

## Verification

```text
bash -n scripts/dev/lab-acme-dns01-agent-writer-smoke.sh
make secret-scan
make fmt-check
make lab-acme-dns01-agent-ha-smoke
```

All listed commands passed on 2026-07-24.

Retained machine-readable artifact:

- `.hexdns-lab/acme-dns01-agent-writer-ha/smoke-observation.json`

The artifact schema is `hexdns-live-acme-dns01-agent-writer-ha-v1`; it records
`IMPLEMENTED_AND_RUNTIME_VERIFIED`, present SOA serial `4100000001`, cleanup
SOA serial `4100000002`, present and cleanup writer status `succeeded`,
Manager authoritative check success, direct hidden-primary TXT absence after
cleanup, secondary TXT absence after cleanup, and site A/site B gateway TXT
absence after cleanup. Raw lab TXT proof material is intentionally not repeated
in this document.

## Limitations

This is local live Docker lab evidence for one HA PowerDNS path. The dynamic
zone secondary observation uses a forced full AXFR snapshot and secondary
authoritative refresh; it does not prove natural IXFR convergence timing. The
gateway cleanup absence is observed after restarting the lab Unbound/dnsdist
path to clear cache state; it does not prove natural TTL expiry. This evidence
does not prove production PostgreSQL or production PowerDNS operation,
production dnsdist/VIP convergence, independent production authoritative
observation, SecureCommKit/HexShield certificate lifecycle automation, UAT,
release, or GA.
