# ADR 0013: TSIG-Protected AXFR/IXFR Zone Replication

## Status

Accepted for Slice 15.

## Context

Slice 14 modeled HA topology but the lab proof still relied on seeded/shared authoritative data. A production-style DNS topology needs a hidden primary and secondaries that receive zones through authenticated transfers.

## Decision

- The HA lab uses isolated PowerDNS primary and secondary PostgreSQL backends.
- The primary serves `corp.internal.` as the hidden primary.
- The secondary starts with secondary zone metadata and obtains records through PowerDNS AXFR.
- A runtime TSIG key is generated under `.hexdns-lab/` and inserted into the two lab PowerDNS backends. The key is ignored by Git and is not printed by smoke scripts.
- Primary transfer ACLs are restricted to the secondary path, and no-key/wrong-key AXFR smoke checks must not expose zone records.
- Manager replication status checks compare SOA serials by querying primary and secondary authoritative endpoints.
- TSIG rotation is staged and policy-driven. Rotation planning exists, but automatic rollout is disabled.

## Consequences

- `make lab-zone-replication-smoke` now proves transfer-based replication by adding a record on the primary and verifying it on the secondary after transfer.
- `make lab-tsig-transfer-smoke` verifies the TSIG-protected path and no-open-AXFR behavior.
- IXFR-specific proof remains future work unless the lab image/config is separately validated for IXFR behavior.
- TSIG secrets are still not encrypted-at-rest in Manager metadata. Production key custody/encryption is an open decision.
- Anycast/BGP, VRRP/keepalived, DNSSEC, DoT, DoH, DoQ, and full HA installer orchestration remain deferred.
