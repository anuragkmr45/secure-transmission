# Signed gateway-policy snapshot format

## Envelope

The reconciler consumes this exact JSON object:

```json
{
  "algorithm": "Ed25519",
  "format": "secure-transmission.gateway-policy.v1",
  "keyId": "policy-2026-a",
  "payload": "<unpadded base64url>",
  "signature": "<unpadded base64url Ed25519 signature>"
}
```

No other fields are accepted. Whitespace in the outer envelope is irrelevant.

`payload` is the UTF-8 byte sequence of the restricted canonical JSON payload,
encoded with unpadded base64url. `signature` is exactly 64 bytes before
base64url encoding.

The bytes signed are:

```text
UTF8("SecureTransmission Gateway Policy Snapshot v1\0")
||
decoded_payload_bytes
```

The NUL byte at the end of the context is part of the input. Signatures made
over the base64url text, a hash rendered as text, or ordinary noncanonical JSON
will not verify.

## Canonical payload

The decoded payload has exactly these keys:

```json
{
  "expiresAt": "2026-07-23T06:09:00.000Z",
  "gatewayId": "gateway-a",
  "generation": 42,
  "issuedAt": "2026-07-23T05:59:00.000Z",
  "policyEpoch": 42,
  "schemaVersion": 1,
  "tuples": [
    {
      "destinationIp": "10.80.0.20",
      "destinationPort": 443,
      "protocol": "tcp",
      "sourceIp": "10.64.0.10"
    }
  ]
}
```

Restricted canonical JSON means:

- object keys are sorted lexicographically;
- there is no insignificant whitespace;
- strings use `JSON.stringify` escaping;
- only null, booleans, strings, arrays, objects, and safe integer numbers are
  permitted;
- duplicate JSON keys cannot survive the canonical byte comparison.

The `canonicalJson()` and `createSignedSnapshotEnvelope()` exports in
`src/index.mjs` are the reference producer functions. They are also exercised
by the tests. The signing private key belongs in the control-plane signing
service or HSM, never on a VPN gateway.

## Snapshot validation

- `gatewayId` must exactly match the local gateway configuration.
- `generation` is a positive JavaScript-safe integer and must be strictly
  greater than the durable local high-water mark.
- `policyEpoch` is a positive JavaScript-safe integer signed into the payload.
  It must be at or above the configured `minimumPolicyEpoch`. This lets a site
  ratchet every firewall forward after an administrator grant/revoke or
  user-scope change, even if the resulting tuple set is byte-for-byte
  unchanged.
- Time values use UTC RFC 3339 with exactly millisecond precision.
- Expiry must be later than issue time, within the configured maximum lifetime,
  and later than the gateway's current time.
- A future issue time is accepted only inside the configured clock-skew bound.
- A tuple has exactly four fields and permits only canonical IPv4 or canonical
  lowercase/compressed IPv6, `tcp` or `udp`, and port 1 through 65535.
- Source and destination use the same address family.
- Runtime application of IPv6 tuples is disabled by default. Set
  `allowIpv6Tuples: true` only after the site has commissioned IPv6 tunnel
  pools, packet-path, conntrack, no-bypass, and HA failover evidence.
- Duplicate tuples are rejected instead of silently collapsed.
- The full snapshot replaces the preceding policy. An omitted tuple is a
  revocation.

Generation allocation and policy-epoch advancement must survive control-plane
failover. Use strongly-consistent database sequences or equivalent single
monotonic sources. Do not let each controller replica allocate generations or
epochs from local memory.

## Trusted key ring

The root-managed key-ring file has this exact structure:

```json
{
  "schemaVersion": 1,
  "keys": [
    {
      "keyId": "policy-2026-a",
      "algorithm": "Ed25519",
      "notBefore": "2026-07-01T00:00:00.000Z",
      "notAfter": "2026-10-01T00:00:00.000Z",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
    }
  ]
}
```

For rotation, install overlapping old and new public keys first, begin signing
with the new key, verify every gateway has accepted it, and only then remove the
old key. Changing the key does not reset the policy generation or policy epoch.

The signature authenticates the snapshot independently of its transport. Use
authenticated, encrypted transport too, and write the inbox file by atomic
rename so the watcher never observes a partial file.

The broker may attach the strong HTTP validator
`"st-gateway-policy-<generation>"`. That ETag is transport metadata, not part
of the signed envelope. A gateway agent may revalidate it with
`If-None-Match` and avoid rewriting the inbox on an empty `304` only after it
has validated that the retained ETag, decoded payload generation, signed
policy epoch, and gateway binding match exactly. The reconciler continues to
trust only the signed payload, its durable generation high-water mark, and the
operator-configured minimum policy epoch.
