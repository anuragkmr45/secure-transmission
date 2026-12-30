# Secure Transmission Integration Contract Test Kit

This kit is for HexDNS and HexShield integration testing. It contains
deterministic snapshots and a local mock server that exercise the Secure
Transmission polling contract without transferring secrets or duplicating the
external product authorities.

## Fixtures

- `fixtures/hexshield-snapshot.v2.json` — positive complete HexShield v2
  application/proxy projection with a deterministic Ed25519 signature.
  `fixtures/hexshield-fixture-v2-public.pem` verifies it. The corresponding
  test private key is not stored; this public fixture identity is never valid
  for production trust.
- `fixtures/hexdns-snapshot.v1.json` — the exact current HexDNS v1 contract
  fixture for a retained application-record projection.
- `fixtures/forbidden-key-material-event.v1.json` — negative event fixture
  that must be rejected because it contains raw seed-shaped key material.

## Provisional external key-provider seam

`key-lifecycle-metadata.v1.schema.json` defines the deliberately narrow
metadata shape reserved for a future HexDNS `key.lifecycle` event: external custody,
non-exportability, key/rotation IDs, purpose, public-key fingerprint, validity,
and lifecycle state. It is a readiness contract, not a claim that HexDNS key
generation or rotation is already connected. The final HexDNS key-management
document may revise this schema before commissioning.

The live event route currently rejects `key.lifecycle` with
`KEY_LIFECYCLE_INTAKE_NOT_COMMISSIONED`. Shape validation alone is not source
authentication. Intake remains fail-closed until an approved HexDNS source
binding, pinned cryptographic envelope verification, retry/idempotency rules,
and recovery procedure are implemented and commissioned.

Private key bytes, raw seeds, entropy, PFX/PKCS#12, certificate private
material, passwords, OTPs, and API tokens never cross this API. Once
commissioned, a lifecycle event will record desired/observed metadata only; a separate approved rollout must
update pinned trust, prove overlap, verify every consumer, and only then retire
the predecessor.

`payloadDigestSha256` is the lowercase SHA-256 of canonical JSON `data`.
Secure Transmission verifies current HexDNS Ed25519 responses when the active
public key is locally pinned: HexDNS `signature.signature` uses canonical
padded Base64, while the older `signature.value` form uses unpadded base64url.
The HexShield fixture uses a deterministic public test identity only. Live
production acceptance still requires the released CA/client identity,
signing-key bundle, separately verified fingerprints, signed control-field
profile, and joint contract evidence.

### Commissioned signed-control profiles

The current HexDNS v1 producer signs only `data`; `sourceGeneration`,
`observedAt`, and `validUntil` are outside that signature. Secure Transmission
therefore never uses those envelope fields as v1 security controls. After the
data signature is verified, the polling client derives its accepted high-water
generation from the maximum signed `records[].sourceGeneration` (or zero for an
empty complete projection). An empty projection is therefore rejected as a
rollback after any nonzero durable high-water mark. The client bounds the wire
`observedAt`/`validUntil` values at receipt, then persists local receipt time
and no source validity claim. Inflating an unsigned envelope generation or
refreshing its timestamps cannot advance high-water state; an older signed
projection is rejected once the signed-data high-water mark has advanced.

HexShield is commissioned only with schema v2. V2 signs the domain-separated
full envelope, including its global `sourceGeneration`, validity timestamps,
projection scope, digest, and data. It does not use the v1 derived
application-generation cursor or a v1 bootstrap digest. This avoids the v1
conflict where certificate, xDS/SDS, probe, or tombstone changes advance
HexShield's global stream without advancing any per-application generation.

HexDNS v1 first bootstrap is fail-closed unless the signed data digest exactly matches a
locally commissioned, out-of-band anchor. Production requires
`INTEGRATION_HEXDNS_BOOTSTRAP_PAYLOAD_DIGEST_SHA256`; the value is the
lowercase 64-character `payloadDigestSha256` from the approved commissioning
artifact, not a value learned from the endpoint being bootstrapped. A missing
anchor returns `INTEGRATION_POLL_BOOTSTRAP_ANCHOR_REQUIRED`; a mismatch returns
`INTEGRATION_POLL_BOOTSTRAP_ANCHOR_MISMATCH` and does not mutate durable state.
The anchored first HexDNS projection must also contain at least one `records[]`
entry with a positive signed `sourceGeneration`. An empty first projection is rejected with
`INTEGRATION_POLL_BOOTSTRAP_PROJECTION_EMPTY`; otherwise its derived generation
would remain zero and the one-time anchor boundary could not be distinguished
from an unbootstrapped source. Commission an approved non-empty snapshot before
starting the worker. A later deletion-to-empty transition must retain a signed
HexDNS record/tombstone representation carrying a positive source generation;
plain empty `records[]` derives zero and is treated as rollback. This paragraph
does not define HexShield v2 generation or retirement semantics.

The anchor prevents an arbitrary valid old v1 projection from becoming the
initial state, but v1 still cannot cryptographically prove the issuance time of
that specifically approved payload because its timestamps are unsigned.
Closing that residual HexDNS boundary requires a new, jointly versioned producer contract whose
signature covers at least `source`, `schemaVersion`, `sourceGeneration`,
`observedAt`, `validUntil`, `payloadDigestSha256`, and `data`. Secure
Transmission rejects unsupported snapshot schema versions, so that future
profile cannot silently fall back to v1. Until the producer implements and the
joint acceptance suite proves the full-envelope profile, v1 requires both the
out-of-band bootstrap anchor and pinned mTLS source channel and must not be
represented as complete cryptographic anti-replay proof.

Generic inbound writes are not a compatibility fallback. Both polling-owned
sources are rejected by `POST /integrations/events` and
`PUT /integrations/snapshots/{source}` with
`INTEGRATION_INBOUND_SOURCE_POLLING_OWNED`; only the pinned polling worker may
advance their durable source state. The provisional HexDNS `key.lifecycle`
event returns the more specific `503 KEY_LIFECYCLE_INTAKE_NOT_COMMISSIONED`;
it is still non-mutating and is not an alternate intake path.

### Offline bootstrap-anchor ceremony

From `server/`, verify the candidate snapshot against the separately delivered
and fingerprint-checked Ed25519 public key:

```powershell
npm.cmd run build
```

```powershell
npm.cmd run verify:integration-snapshot -- --snapshot C:\commissioning\hexdns-snapshot.json --public-key C:\commissioning\hexdns-signing-public.pem --expected-source hexdns --expected-key-id CHANGE_ME_HEXDNS_SIGNING_KEY_ID
```

The verifier is offline: it accepts regular local files only, performs no
network lookup, validates the strict snapshot shape and canonical data digest,
verifies the Ed25519 signature with the explicitly supplied pinned key and key
ID, rejects an empty first projection, and prints
`bootstrapPayloadDigestSha256`. Copy that value to
`INTEGRATION_HEXDNS_BOOTSTRAP_PAYLOAD_DIGEST_SHA256` through the controlled
deployment workflow. For a HexShield v2 artifact, run the same tool with
`--expected-source hexshield`; it prints a full-envelope v2 approval record,
  including `projectionScopeSha256`, and no bootstrap digest is configured. Pin
  that scope hash as `INTEGRATION_HEXSHIELD_PROJECTION_SCOPE_SHA256`. For an
  approved scope add/remove, deploy one distinct
  `INTEGRATION_HEXSHIELD_NEXT_PROJECTION_SCOPE_SHA256` before HexShield changes
  its reader scope and advances the signed global source generation. After all
  replicas/workers converge, promote next to current and remove the old digest;
  rollback is allowed only during overlap. Never serve two scopes at one source
  generation. The verifier
rejects expired, too-old, or excessively future-dated v2 artifacts. The tool
never trusts `signature.publicKey` embedded in the snapshot. Only schema-v1
output labels `observedAt`, `validUntil`, and envelope `sourceGeneration` as
unsigned; HexShield v2 signs those fields and the projection scope.

## Mock server

Run from the repository root:

```powershell
node server\contracts\integrations\mock-server.mjs --port 18081
```

Endpoints:

- `GET /hexshield/snapshot?after_generation=N&schema_version=2`
- `GET /hexdns/snapshot?after_generation=N&schema_version=1`

The mock server returns deterministic `application/json`, rejects unsupported
paths and schema versions, and never asks for tokens, passwords, PFX/PKCS#12,
private keys, OTPs, seeds, or entropy.
