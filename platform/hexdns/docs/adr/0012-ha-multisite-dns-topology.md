# ADR 0012: HA Multi-Site DNS Topology

## Status

Accepted for Slice 14 foundation.

## Context

HexDNS Airgap needs to model production-style DNS deployments where clients query site-local dnsdist edges, edges forward to site-local recursive resolvers, resolvers use authoritative servers for internal zones, and authoritative DNS uses a hidden primary plus secondaries. The control plane must model this safely without turning Manager API into the DNS data path.

## Decision

Slice 14 adds Manager-side topology models, validation, planning, and guarded apply:

- Sites model DC1/DC2-style locations, production flags, health, and network CIDRs.
- Authoritative clusters model hidden primary and secondary members.
- Resolver pools model site-local Unbound nodes, strict air-gap behavior, trusted CIDRs, and authoritative backends.
- Edge pools model dnsdist nodes and resolver backends.
- Zone replication policy/status tracks intended primary-to-secondary transfer state.
- TSIG keys are generated with crypto-random material and redacted from API responses, logs, diagnostics, and support bundles.
- Failover planning/simulation is dry-run. Recording failover events is explicit, permissioned, idempotent, and audited.
- `HEXDNS_ENABLE_TOPOLOGY_APPLY=false` remains the default. When enabled for lab/dev, topology apply writes per-node desired state only. Agents still poll and apply locally; Manager does not reload DNS services.

## Validation Model

The topology validator emits pass, warning, or fail findings with rule IDs and remediation hints. It checks:

- Manager node presence.
- At least one authoritative primary per cluster.
- Hidden primary not client-facing.
- Production warnings for insufficient authoritative/resolver/edge redundancy.
- Resolver pools point to authoritative servers and do not create open resolvers.
- Edge pools point to resolver pools or explicit backends.
- TSIG policy is present for production primary-secondary transfers.
- Replication policies have source and targets.
- Production sites have failover paths.

## Lab Model

The HA lab profile adds high-port DNS services:

- Site A dnsdist: `127.0.0.1:1153`
- Site A Unbound: `127.0.0.1:1154`
- HA primary PowerDNS: `127.0.0.1:1155`
- Site B dnsdist: `127.0.0.1:1253`
- Site B Unbound: `127.0.0.1:1254`
- HA secondary PowerDNS: `127.0.0.1:1255`

The lab proves client-facing resolution through both site edges and preserves strict refusal for public external names. Zone replication smoke currently proves seeded SOA consistency, not production AXFR/IXFR.

## Consequences

- Existing single-path lab smokes remain unchanged.
- HA/multi-site behavior is available behind an explicit compose profile.
- Topology apply is a desired-state operation only and does not bypass agent health-gated apply.
- TSIG secret encryption-at-rest remains unresolved. Secrets are redacted everywhere practical, but production key custody needs final design.
- BGP anycast, VRRP/keepalived, full PowerDNS AXFR/IXFR proof, XFR-over-TLS, DNSSEC, and production HA installer orchestration remain future work.
