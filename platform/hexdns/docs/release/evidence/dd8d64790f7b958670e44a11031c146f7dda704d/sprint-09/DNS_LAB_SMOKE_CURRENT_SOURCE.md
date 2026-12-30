---
title: Current-source authoritative, recursive, and edge DNS smoke
status: bounded-runtime-evidence
scope: PowerDNS Authoritative, Unbound stub path, dnsdist routing, and Manager provider mutation
owner_role: DNS Engineer
last_reviewed_sha: 439ef79
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [TRD-DNS-001, TRD-DNS-002, TRD-DNS-003]
related_adrs: [ADR-0021, ADR-0022]
---

# Current-source authoritative, recursive, and edge DNS smoke

## Outcome

The documented `make lab-up` → `make lab-dns-smoke` → `make lab-down` sequence
passed against the current source. The smoke observed:

- PowerDNS Authoritative SOA and seeded A records directly on port `5300`.
- Unbound stub resolution on port `5301`.
- dnsdist UDP and TCP routing on port `5302`.
- Strict air-gap behavior: `example.com A` returned `REFUSED` through dnsdist.
- Manager PowerDNS-provider create/read/delete behavior for a temporary A
  record, with direct authoritative read-back after apply and delete.

## Evidence

Evidence:

- `scripts/dev/lab-dns-smoke.sh:1-62` — binds the smoke to the documented
  loopback ports and requires all lab services to be running.
- `scripts/dev/lab-dns-smoke.sh:90-155` — reads PowerDNS, Unbound, and dnsdist
  answers and verifies external recursion is refused.
- `scripts/dev/lab-dns-smoke.sh:157-263` — starts the Manager/provider path,
  applies a temporary record, reads it through dnsdist, then confirms deletion
  against PowerDNS Authoritative.
- `deploy/lab/dnsdist.conf` and `deploy/lab/unbound.conf` — current lab edge
  routing and resolver policy.

## Verification

- `make lab-up` — pass; the expected linux/amd64 Unbound image warning was
  emitted on the linux/arm64 host.
- `make lab-dns-smoke` — pass; authoritative, recursive, edge UDP/TCP,
  REFUSED external query, Manager apply, authoritative read-back, and delete
  checks all passed.
- `make lab-down` — pass; lab containers and network were removed.

## Boundary and remaining qualification

This is bounded laboratory evidence. It does not prove production topology,
authenticated AXFR/IXFR convergence, DNSSEC signing/rollover, Agent-only
writer ownership, multi-node failover, independent external observation,
PowerDNS multi-RRset atomicity, clean-target ARM64 qualification, UAT, or
production acceptance. Product, release, production, and GA remain
**NO-GO / UNVERIFIED**.
