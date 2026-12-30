# Secure Transmission Provider Integration

Status: `TECHNICALLY_COMPLETE_WITH_EXTERNAL_GATES`

Implementation baseline: `eb17ba74ac0428bc857f2df1ff91e2fbe54fc522`

HexShield exposes a provider-owned, signed, complete application projection for
Secure Transmission. Secure Transmission pulls it; HexShield never pushes
polling-owned state into Secure Transmission's generic event or snapshot
ingress. HexFlow has no runtime role.

## Endpoint and reader boundary

The canonical endpoint is:

```text
GET /api/v1/integrations/secure-transmission/snapshot?after_generation=N&schema_version=1
```

The dedicated provider service requires HTTPS, site mTLS, a purpose-scoped
bearer reader, configured client-certificate SHA-256 bindings, exact query and
source headers, and `Accept: application/json`. It returns only HTTP 200 JSON
with `Cache-Control: no-store`, no compression, and a complete snapshot.
Redirects, wrong bearer/certificate/source, stale cursor, unsupported version,
oversize output, and malformed input fail closed with a closed provider-error
shape. The reader role has only the purpose-specific projection queries from
`deploy/postgres/roles/secure-transmission-provider.sql`.

No response, log, evidence file, migration, or database row contains a private
key, raw bearer token, DNS-01 value, password, seed, entropy, PFX/PKCS12, or
secret-store payload. Public fingerprints, public certificate metadata, key
IDs, state, generations, timestamps, and evidence digests are allowed.

## Complete projection and generation

Migration `021_secure_transmission_snapshot_projection.sql` adds durable source
generation, application/route/certificate/backend projections, retained
tombstones, signer metadata, and reader bindings. Every committed
projection-affecting mutation advances the positive source generation exactly
once. Reads, rejected changes, retries, and no-ops do not. Backup retains the
generation floor; restore must reconcile forward and cannot resurrect retired
state.

Each application projection binds stable `applicationId` and
`applicationGeneration` to:

- lifecycle and suspension/retirement state;
- protected VIP and exact listener tuple;
- exact Host/SNI route and route generation;
- backend pool, TLS/mTLS mode, expected backend identity, and health;
- certificate ID, public fingerprint, validity/revocation and trust metadata;
- xDS/SDS desired, ACK/NACK and last-known-good generations;
- independent activation probe status and evidence references;
- DNS state/reference without raw DNS-01 material.

Backends never replace the protected VIP, unknown application identities are
not auto-created, and wildcard/catch-all routing is not introduced.

## Signing and capacity

V1 signs canonical `data` with a purpose-separated Ed25519 key. The private key
is file/secret-provider material outside PostgreSQL. Consumers pin the
configured key IDs and public keys; an embedded key cannot establish trust.
Current/next overlap and cutover are supported. The old metadata-only external
signer is not a production profile.

V2 has a closed full-envelope schema and implementation but is disabled by
default pending explicit security approval and coordinated provider/consumer
rollout. V1 remains the active production candidate.

V1 is a complete snapshot with a 1 MiB cap and no implicit paging/deltas.
Reference measurements were 1,492 bytes for one application, 1,471,264 bytes
for 1,000, 14,782,264 bytes for 10,000, and 1,047,328 bytes for the largest
measured under-cap projection of 712 applications. Intended 1,000+
application scale is therefore a `CONTRACT_CAPACITY_BLOCKER` requiring an
approved versioned contract change.

## Activation, suspension, and retirement

HexShield may report active provider state only after certificate validity,
backend health, exact xDS/SDS ACKs, last-known-good consistency, and the
independent activation probe are satisfied. Secure Transmission also requires
the matching authoritatively live HexDNS projection before granting access.
Pending or desired-only state is never active.

Retirement is explicit and forward-only:

1. suspend the application and withdraw Secure Transmission authorization;
2. request the exact owned RRset removal through HexDNS's canonical removal
   operation—never generic DNS CRUD or deletion by omission;
3. wait for Agent apply, provider readback, secondary convergence,
   authoritative/VIP/resolver absence and independent observation;
4. observe the positive-generation HexDNS tombstone;
5. remove the route from xDS/SDS and wait for runtime removal ACK;
6. mark HexShield retired and retain its provider tombstone.

DNS-removal intent alone is not retirement. DNS removal without HexShield
retirement yields suspension. Reappearance requires a newer approved coherent
generation; restore cannot rewind the tombstone floor.

## Deployment and recovery

`deploy/kubernetes/secure-transmission-provider/` defines three replicas, a
PDB with minimum two available, anti-affinity/topology spread, restricted
security contexts, no service-account token, purpose-specific NetworkPolicy,
and the dedicated mTLS service. Site overlays must provide immutable images,
approved CIDRs, CA/revocation, reader identities, token/key references,
PostgreSQL HA and monitoring.

Local tests cover signing, strict auth, projection completeness, replay and
generation behavior, suspension/retirement/tombstones, Kubernetes rendering,
logical restore and real PostgreSQL worker lease/side-effect fencing. They do
not prove production PKI/HSM, physical failure domains, production HA/PITR,
target no-bypass, live HexDNS, independent QA/UAT, or production approval.

The external acceptance file that should define COM-001..012,
HDNS-001..014, HSH-001..013 and E2E-001..010 is present but zero bytes.
Exact row-level acceptance remains `BLOCKED_EXTERNAL`; no unknown row is
assigned an invented pass.

## Implementation references

- `internal/integrations/secure-transmission/`
- `services/secure-transmission-provider/server.js`
- `schemas/secure-transmission-hexshield-snapshot.v1.schema.json`
- `schemas/secure-transmission-hexshield-snapshot.v2.schema.json`
- `migrations/021_secure_transmission_snapshot_projection.sql`
- `internal/integrations/hexdns/application-record-removal.js`
- `test/secure-transmission-snapshot.test.js`
- `test/secure-transmission-deployment.test.js`
- `test/restore-reconciliation.test.js`
- `test/worker-control-plane.test.js`
