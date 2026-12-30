---
title: Hidden-Primary, Read-Only-Secondary Topology and Zone Ownership
status: proposed
scope: HexDNS Version 1 authoritative DNS topology
owner_role: DNS Engineer and Principal Architect
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-12
supersedes: [ADR-0012 production topology clauses, ADR-0013 production transfer clauses]
related_requirements: [BRD-MAT-002, PRD-MAT-002, FRD-MAT-002, NFR-MAT-002, TRD-MAT-002, GA-MAT-002]
related_adrs: [ADR-0020, ADR-0024, ADR-0025]
---

# ADR 0021: Hidden-Primary, Read-Only-Secondary Topology and Zone Ownership

## Status

Proposed. Cross-role content review completed on 2026-07-12; human decision acceptance and implementation evidence remain pending.

## Context

The repository has HA topology models and a primary/secondary transfer lab, but it does not enforce one production writer, secondary quorum, network failover or Manager/database HA. Some lab resolver configurations query both primary and secondary, so a hidden-primary label is not by itself a production boundary.

## Decision

- Each managed zone has one current ownership record and zone epoch.
- The writable PowerDNS primary is hidden from ordinary client ingress.
- The assigned fenced Agent writes the primary through a local/management-only API.
- Authoritative secondaries are read-only and receive NOTIFY plus scoped-TSIG AXFR/IXFR.
- Recursive resolvers use approved authoritative secondaries for normal service; direct primary queries are management verification only.
- Secondary quorum and site requirements are zone policy, recorded with observed evidence.
- Catalog zones and catalog-member automation are default-deny and out of V1 canary/cutover. Future enablement requires a separate accepted safeguard ADR, bounded deletion policy, dry-run/confirmation controls, and failure-injected mass-deletion/propagation/recovery tests.

## Consequences

Primary loss does not stop existing secondary serving, but new writes stop until controlled ownership/fencing recovery. DNS serving availability and control-plane availability are intentionally different.

## Migration and recovery

Canary low-risk zones on one primary and required secondaries. Establish transfer identity and resolver routing before writer cutover. Primary reassignment increments zone epoch and invalidates old leases. Never allow two writable primaries for one epoch.

## Verification required

- Primary update and secondary convergence.
- Unauthenticated/incorrect-TSIG transfer rejection.
- Stale-secondary and quorum state.
- Resolver continues on secondary during primary/Agent outage.
- Stale primary cannot resume mutation after reassignment.
- Catalog zones are ineligible by default and cascade/member deletion attempts fail without affecting ordinary zone serving state.
