---
title: ACME DNS-01 live Agent writer smoke evidence
status: Review
owner: Security Engineer
---

# ACME DNS-01 Live Agent Writer Smoke

## Scope

This evidence covers a bounded live lab smoke added after base commit
`4cf65e9b`: a Manager durable ACME DNS-01 intent is compiled into signed
auth-primary desired state, delivered to a real `hexdns-agent poll-once`,
applied through the Unix-socket `hexdns-zone-writer`, written to lab PowerDNS,
and observed by direct hidden-primary DNS queries for both present and cleanup.

Classification: `IMPLEMENTED_AND_RUNTIME_VERIFIED` for the local lab
Manager-to-Agent-to-zone-writer-to-PowerDNS DNS-01 present and cleanup path,
including direct hidden-primary DNS observation. This does not prove secondary
or VIP convergence.

Current-source rerun: `d190172b`

## Verified Behavior

- The smoke starts lab Manager PostgreSQL, PowerDNS PostgreSQL, `pdns-auth`,
  HTTPS Manager API, real Agent config, and real zone-writer process.
- The Agent uses mTLS to the Manager and validates signed desired-state
  envelopes, expiry, and zone-delivery fences before applying DNS state.
- The Manager records a durable ACME DNS-01 present intent without using the
  legacy Manager/provider mutation lane.
- The Manager compiles the ACME TXT proof into signed auth-primary desired
  state and advances the SOA serial from `4100000000` to `4100000001`.
- A real `hexdns-agent poll-once` claims the signed desired state and applies
  it through the Unix-socket zone-writer gateway.
- The zone-writer mutates lab PowerDNS, verifies PowerDNS readback, and returns
  `zoneWriter.status=succeeded`.
- Direct DNS queries against the lab hidden primary observe the challenge TXT
  owner present at SOA serial `4100000001`.
- A Manager authoritative check records propagation using the configured
  authoritative probe.
- Cleanup records a durable cleanup intent, compiles a cleanup desired state
  that removes the exact ACME TXT proof, advances the SOA serial to
  `4100000002`, and is applied by another real Agent poll through the writer.
- Direct hidden-primary DNS queries observe the challenge TXT value absent, and
  the second cleanup call records `cleanup_observed`.

## Runtime Corrections Exercised

The smoke forced several production-path fixes before it passed:

- PKI CSR signing now reports certificate expiry from the parsed leaf
  certificate, matching X.509 second-precision encoding.
- Manager desired-state delivery stores the exact prepared signed envelope
  payload, avoiding post-storage metadata drift that breaks Agent hash checks.
- Postgres ACME intent compilation now projects desired RRset changes into the
  active record tables used for Agent zone RRset derivation.
- ACME present and cleanup desired-state compilation advances the apex SOA
  serial on DNS-01 RRset changes so writer fencing can observe monotonic DNS
  state.
- Lab PowerDNS zone creation disables API SOA auto-editing for exact writer
  SOA contracts and bootstraps explicit SOA/NS RRsets for positive serial
  evidence.
- The lab compose path exposes the Manager runtime flags required for fenced
  Agent ACME publication, desired-state signature enforcement, secrets custody,
  and authoritative DNS-01 probing.

## Verification

```text
bash -n scripts/dev/lab-acme-dns01-agent-writer-smoke.sh
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/pki -count=1
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/store -run 'ACMEDNS01|ZoneChangeSet|DesiredState' -count=1
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/dns -run PowerDNS -count=1
make lab-acme-dns01-agent-writer-smoke
```

All listed commands passed on 2026-07-24. `make
lab-acme-dns01-agent-writer-smoke` was rerun successfully at current source
`d190172b` on 2026-07-25 after the PowerDNS writer strict SOA-advance
hardening.

Retained machine-readable artifact:

- `.hexdns-lab/acme-dns01-agent-writer/smoke-observation.json`

The artifact schema is `hexdns-live-acme-dns01-agent-writer-v1`; it records
`IMPLEMENTED_AND_RUNTIME_VERIFIED`, present and cleanup writer status
`succeeded`, Manager authoritative check success, and direct authoritative TXT
absence after cleanup. The current-source rerun wrote artifact SHA-256
`14da11719f6fcdc592cb0127bd2542374c08ae215c0f4666796833b3fd51d3fe`, zone
`acme-agent-1784945415.corp.internal.`, present SOA serial `2026072501`, and
cleanup SOA serial `2026072502`. Raw lab TXT proof material is intentionally
not repeated in this document.

## Limitations

This is local live Docker lab evidence for one hidden-primary PowerDNS path. It
does not prove secondary convergence, dnsdist/VIP convergence, production
PostgreSQL or production PowerDNS operation, independent production
authoritative observation, SecureCommKit/HexShield certificate lifecycle
automation, UAT, release, or GA.
