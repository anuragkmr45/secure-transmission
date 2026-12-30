# Firewall kernel-apply acknowledgement v1

This protocol is a local, one-way trust boundary from the root-run firewall
reconciler to the unprivileged OpenVPN gateway agent. It is not a
control-plane assertion and must use a gateway-local signing key unrelated to
the policy-signing, tunnel, broker mTLS, or OpenVPN keys.

## Envelope

The acknowledgement file is restricted canonical JSON followed by exactly
one LF:

```json
{"algorithm":"Ed25519","format":"secure-transmission.firewall-apply-ack.v1","keyId":"vpn-gw-01-firewall-ack-2026-a","payload":"BASE64URL","signature":"BASE64URL"}
```

The envelope has exactly five fields:

- `algorithm` is `Ed25519`.
- `format` is `secure-transmission.firewall-apply-ack.v1`.
- `keyId` selects one currently valid key in the gateway agent's pinned local
  acknowledgement keyring.
- `payload` is the unpadded canonical base64url encoding of the canonical JSON
  payload bytes.
- `signature` is the unpadded canonical base64url encoding of exactly 64
  Ed25519 signature bytes.

The signature input is:

```text
UTF8("SecureTransmission Firewall Kernel Apply Acknowledgement v1\0")
||
payload_bytes
```

## Payload

Every payload contains exactly:

```json
{
  "schemaVersion": 1,
  "gatewayId": "vpn-gw-01",
  "highWaterGeneration": 42,
  "generation": 42,
  "policyEpoch": 7,
  "policyPayloadSha256": "64-lowercase-hex",
  "policyExpiresAt": "2026-07-23T06:10:00.000Z",
  "kernelAppliedAt": "2026-07-23T06:00:00.000Z",
  "status": "applied"
}
```

For `applied` and `degraded`, `generation` equals
`highWaterGeneration`; `policyEpoch` equals the signed administrator-policy
epoch from the verified snapshot; `policyPayloadSha256` is SHA-256 over the
decoded payload bytes of the verified
`secure-transmission.gateway-policy.v1` envelope; and `policyExpiresAt` is
copied from that verified snapshot.

`degraded` means the exact nftables transaction is active but at least one
removed conntrack record could not be deleted. The gateway agent treats it as
not ready and drains sessions.

For `failClosed`, `generation`, `policyEpoch`, `policyPayloadSha256`, and
`policyExpiresAt` are JSON `null`, and `highWaterGeneration` must be at least
the generation the gateway agent is waiting on. It proves only that deny-all
was installed for that generation or a later reserved generation; the gateway
agent never treats it as authorization readiness.

## Acceptance rules

The gateway agent accepts readiness only when all of these hold:

1. The file is a root-owned, non-symlink regular file not writable by group or
   others, and it remains the same inode throughout a no-follow read.
2. File, envelope, base64url, UTF-8, and payload encodings are canonical and
   within their fixed size limits.
3. The Ed25519 signature verifies under a pinned key valid both at
   `kernelAppliedAt` and at verification time.
4. `gatewayId`, `generation`, `policyEpoch`, and `policyPayloadSha256`
   exactly match the most recent broker response and atomically delivered
   policy envelope.
5. `kernelAppliedAt` is neither stale nor beyond configured clock skew, the
   policy is unexpired, and `status` is exactly `applied`.

Thus an old but valid acknowledgement cannot authorize a newer generation, a
different administrator-policy epoch, the same generation with substituted
payload bytes, another gateway, or a dead firewall watchdog.

## Publication and crash semantics

The reconciler creates an exclusive temporary file in the root-owned runtime
directory, writes mode `0640`, fsyncs it, atomically renames it, and fsyncs the
directory. It publishes `applied` only after:

1. policy signature/schema/time verification;
2. `nft --check`;
3. durable high-water reservation;
4. atomic nftables commit;
5. conntrack cleanup; and
6. durable applied-state save including the exact signed policy epoch and
   payload digest.

Each watchdog reassertion refreshes `kernelAppliedAt`. An interrupted reserved
generation, apply failure, expiry, or durable-state failure produces
fail-closed state or removes the prior acknowledgement. If acknowledgement
publication fails, the reconciler process fails; systemd coupling withdraws
the gateway, and acknowledgement staleness independently drains sessions.

Schema-v1 firewall state from releases before this protocol has no payload
digest, and schema-v2 state has no explicit policy epoch. During staged
upgrade, the reconciler may adopt the missing digest/epoch only from a
currently valid signed envelope whose generation, expiry, digest when already
present, and canonical tuple set exactly equal that already-applied state. All
later duplicates remain replays.
