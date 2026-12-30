# Secure Transmission Reconciliation Snapshot

Status: `TECHNICALLY_COMPLETE_WITH_EXTERNAL_GATES`

Implementation baseline: `675d90bd44f16c106faac2f15693cf8f5c0e46ed`

HexDNS publishes a provider-owned, signed, complete DNS projection for Secure
Transmission. Secure Transmission pulls this projection; HexDNS does not push
polling-owned state into Secure Transmission's generic event or snapshot APIs.

## Authority and transport boundary

The canonical endpoint is:

```text
GET /api/v1/integrations/secure-transmission/snapshot?after_generation=N&schema_version=1
```

The unhyphenated route remains a deprecated compatibility alias. Production
polling requires HTTPS, a client certificate accepted by the Manager TLS
boundary, an exact scoped bearer reader, the expected source and cursor
headers, `Accept: application/json`, and the exact query values. Success is
HTTP 200 with `Content-Type: application/json`, `Cache-Control: no-store`, and
no compression. Redirects, partial/not-modified responses, unexpected bodies,
oversize snapshots, cursor-ahead requests, and unauthorized identities fail
closed with the closed provider-error contract.

Secure Transmission may use only the Manager API and normal DNS query paths.
It receives no PowerDNS credential, database access, zone-file access, TSIG,
DNSSEC private key, snapshot private key, or other secret material.

## Coherent projection and generation

Migration `096_secure_transmission_coherent_projection.sql` adds the durable
provider generation, projected application records, resolver views, removal
state, tombstones, and reader bindings. A repeatable-read snapshot transaction
reads one coherent generation of all projected objects.

`sourceGeneration` is a positive durable safe integer. It is independent of
SOA serials, wall-clock time, and process lifetime. One committed
projection-affecting mutation advances it once; reads, rejected operations,
idempotent replay, and no-ops do not. Backup exports the coherent projection,
generation and safe public signer metadata. Restore must preserve or advance
the generation floor and must reconcile forward before polling resumes.

Application records use stable `applicationId` plus
`applicationGeneration`. Availability is true only when retained independent
evidence shows the exact governed RRset is authoritatively observed without
drift. Resolver views are persistent observations, not copies of desired
state, and include UDP/TCP, expected/observed RRsets, freshness, status, drift,
and evidence references.

## Removal and tombstones

Removal is explicit:

```text
POST /api/v1/integrations/hexshield/application-record-removals
GET  /api/v1/integrations/hexshield/application-records/{changeId}/tombstone
```

The request binds application identity/generation, complete owned RRset,
zone, environment, site, approved gateway values, approval context,
correlation, expiry, scopes, and idempotency. Omission and empty-value creates
are not deletion. Sibling records and unrelated DNS-01 TXT values are
preserved. A positive-generation tombstone is emitted only after Agent apply,
writer readback, secondary convergence, authoritative and VIP absence,
resolver absence after approved cache/TTL handling, and independent
observation. Tombstones are retained so restore cannot resurrect retired DNS.

DNS-01 remains a separate HexShield-to-HexDNS contract. `202 intent_recorded`
means durable pending intent only. Automatic desired-state enqueue is still
not live DNS; success requires fenced Agent apply and authoritative evidence.

## Signing and versions

Schema v1 signs canonical `data` with purpose-separated Ed25519. The envelope
contains `source`, `schemaVersion`, `sourceGeneration`, `observedAt`,
`validUntil`, `payloadDigestSha256`, signature metadata, and `data`. The
private key stays outside PostgreSQL and responses. Production startup rejects
the old external metadata-only signer. Secure Transmission trusts configured
key IDs and pinned public keys, never an embedded key.

Schema v2 is implemented as a closed full-envelope signature profile but is
disabled by default. Production enablement requires explicit security
approval and coordinated consumer/provider rollout. V1 remains the active
production candidate.

## Capacity and evidence

The v1 contract is a complete snapshot with no paging or deltas. The 1 MiB
consumer ceiling is enforced. The reference consumer benchmark measured:

| Projection | 1 item | 1,000 | 10,000 | Largest measured below 1 MiB |
| --- | ---: | ---: | ---: | ---: |
| HexDNS records | 852 B | 832,941 B | 8,389,197 B | 1,257 records / 1,047,867 B |

Ten thousand records exceed v1 and are a `CONTRACT_CAPACITY_BLOCKER` for that
scale. No paging or delta extension is implied.

Verified local evidence includes complete Manager and Agent Go suites, vet,
builds, route parity 224/224, version parity, 11/11 Compose renders, Kustomize
render, signing/removal/backup tests, and Secure Transmission's real TLS,
signature, replay, materialization and capacity suites. Production Manager
mTLS/PKI, physical topology, independent QA/UAT, real HA/restore, and the exact
external acceptance-row text remain external or human gates.

## Implementation references

- `services/manager-api/migrations/096_secure_transmission_coherent_projection.sql`
- `services/manager-api/internal/store/secure_transmission_projection.go`
- `services/manager-api/internal/api/secure_transmission_snapshot.go`
- `services/manager-api/internal/api/hexshield_removal.go`
- `services/manager-api/internal/signing/signing.go`
- `services/manager-api/openapi/openapi.yaml`
- `contracts/secure-transmission/v1/`
- `contracts/secure-transmission/v2/`
- `deploy/kubernetes/secure-transmission-integration/`
