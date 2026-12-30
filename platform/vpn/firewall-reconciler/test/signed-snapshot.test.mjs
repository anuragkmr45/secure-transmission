import assert from "node:assert/strict";
import { sign } from "node:crypto";
import { test } from "node:test";
import {
  SignatureError,
  SIGNATURE_CONTEXT,
  ValidationError,
  canonicalJson,
  verifySignedSnapshot,
} from "../src/index.mjs";
import {
  KEYRING,
  NOW,
  PRIVATE_KEY_PEM,
  TCP_TUPLE,
  signSnapshot,
  snapshot,
} from "./helpers.mjs";

const options = {
  expectedGatewayId: "gateway-a",
  nowMs: NOW,
  maximumLifetimeMs: 15 * 60_000,
};

test("verifies a canonical signed full snapshot", () => {
  const verified = verifySignedSnapshot(
    signSnapshot(snapshot({ tuples: [TCP_TUPLE] })),
    KEYRING,
    options,
  );
  assert.equal(verified.generation, 1);
  assert.equal(verified.policyEpoch, 1);
  assert.deepEqual(verified.tuples, [TCP_TUPLE]);
});

test("rejects signature tampering before policy use", () => {
  const envelope = signSnapshot(snapshot());
  envelope.signature =
    `${envelope.signature.startsWith("A") ? "B" : "A"}${envelope.signature.slice(1)}`;
  assert.throws(
    () => verifySignedSnapshot(envelope, KEYRING, options),
    SignatureError,
  );
});

test("rejects noncanonical payload JSON and duplicate-key encodings", () => {
  const envelope = signSnapshot(snapshot());
  envelope.payload = Buffer.from(
    '{"schemaVersion":1, "schemaVersion":1}',
  ).toString("base64url");
  assert.throws(
    () => verifySignedSnapshot(envelope, KEYRING, options),
    SignatureError,
  );
  assert.equal(canonicalJson({ b: 2, a: 1 }), '{"a":1,"b":2}');
});

test("rejects valid signatures over noncanonical payload JSON bytes", () => {
  const payload = JSON.stringify(snapshot(), null, 2);
  const payloadBytes = Buffer.from(payload, "utf8");
  const envelope = {
    algorithm: "Ed25519",
    format: "secure-transmission.gateway-policy.v1",
    keyId: "policy-2026-a",
    payload: payloadBytes.toString("base64url"),
    signature: sign(
      null,
      Buffer.concat([SIGNATURE_CONTEXT, payloadBytes]),
      PRIVATE_KEY_PEM,
    ).toString("base64url"),
  };

  assert.throws(
    () => verifySignedSnapshot(envelope, KEYRING, options),
    /restricted canonical JSON encoding/u,
  );
});

test("strict schema rejects extra fields and unsafe tuples", () => {
  const extra = snapshot();
  extra.rawNft = "accept";
  assert.throws(
    () => verifySignedSnapshot(signSnapshot(extra), KEYRING, options),
    ValidationError,
  );

  const injected = snapshot({
    tuples: [
      {
        ...TCP_TUPLE,
        sourceIp: "10.64.0.10; accept",
      },
    ],
  });
  assert.throws(
    () => verifySignedSnapshot(signSnapshot(injected), KEYRING, options),
    ValidationError,
  );
});

test("rejects missing or stale signed policy epochs before policy use", () => {
  const missingPolicyEpoch = snapshot();
  delete missingPolicyEpoch.policyEpoch;
  assert.throws(
    () => verifySignedSnapshot(signSnapshot(missingPolicyEpoch), KEYRING, options),
    /exactly/u,
  );

  assert.throws(
    () =>
      verifySignedSnapshot(
        signSnapshot(snapshot({ policyEpoch: 41 })),
        KEYRING,
        { ...options, minimumPolicyEpoch: 42 },
      ),
    /snapshot\.policyEpoch/u,
  );
});

test("rejects malformed trusted keyring entries before signature verification", () => {
  assert.throws(
    () =>
      verifySignedSnapshot(
        signSnapshot(snapshot()),
        new Map([[
          "policy-2026-a",
          {
            keyId: "policy-2026-a",
            publicKey: { asymmetricKeyType: "rsa" },
            notBeforeMs: Date.parse("2026-01-01T00:00:00.000Z"),
            notAfterMs: Date.parse("2027-01-01T00:00:00.000Z"),
          },
        ]]),
        options,
      ),
    /trusted keyring entry is invalid/u,
  );
});

test("rejects malformed verifier options before trusting snapshot policy fields", () => {
  const cases = [
    { nowMs: "2026-07-23T06:00:00.000Z" },
    { maximumTuples: "100000" },
    { maximumLifetimeMs: Number.NaN },
    { futureClockSkewMs: -1 },
    { enforceTime: "true" },
    { allowIpv6Tuples: "false" },
    { minimumPolicyEpoch: 1.5 },
    { expectedGatewayId: "gateway a" },
  ];
  for (const item of cases) {
    assert.throws(
      () =>
        verifySignedSnapshot(
          signSnapshot(snapshot()),
          KEYRING,
          { ...options, ...item },
        ),
      ValidationError,
    );
  }
});

test("rejects snapshots whose lifetime extends outside the signing key validity window", () => {
  const keyring = new Map([
    [
      "policy-2026-a",
      {
        keyId: "policy-2026-a",
        publicKey: KEYRING.get("policy-2026-a").publicKey,
        notBeforeMs: Date.parse("2026-07-23T06:00:00.000Z"),
        notAfterMs: Date.parse("2026-07-23T06:05:00.000Z"),
      },
    ],
  ]);

  assert.throws(
    () =>
      verifySignedSnapshot(
        signSnapshot(snapshot({
          issuedAt: "2026-07-23T05:59:59.000Z",
          expiresAt: "2026-07-23T06:04:00.000Z",
        })),
        keyring,
        { ...options, nowMs: Date.parse("2026-07-23T06:01:00.000Z") },
      ),
    /lifetime extends outside the signing key validity window/u,
  );

  assert.throws(
    () =>
      verifySignedSnapshot(
        signSnapshot(snapshot({
          issuedAt: "2026-07-23T06:05:00.000Z",
          expiresAt: "2026-07-23T06:06:00.000Z",
        })),
        keyring,
        {
          ...options,
          nowMs: Date.parse("2026-07-23T06:04:50.000Z"),
          futureClockSkewMs: 30_000,
        },
      ),
    /lifetime extends outside the signing key validity window/u,
  );

  assert.throws(
    () =>
      verifySignedSnapshot(
        signSnapshot(snapshot({
          issuedAt: "2026-07-23T06:01:00.000Z",
          expiresAt: "2026-07-23T06:05:01.000Z",
        })),
        keyring,
        { ...options, nowMs: Date.parse("2026-07-23T06:02:00.000Z") },
      ),
    /lifetime extends outside the signing key validity window/u,
  );
});

test("rejects wrong gateway, expired, future, overlong, and duplicate snapshots", () => {
  const cases = [
    snapshot({ gatewayId: "gateway-b" }),
    snapshot({ expiresAt: "2026-07-23T06:00:00.000Z" }),
    snapshot({
      issuedAt: "2026-07-23T06:01:00.000Z",
      expiresAt: "2026-07-23T06:05:00.000Z",
    }),
    snapshot({
      issuedAt: "2026-07-23T05:00:00.000Z",
      expiresAt: "2026-07-23T06:01:00.000Z",
    }),
    snapshot({ tuples: [TCP_TUPLE, TCP_TUPLE] }),
  ];
  for (const payload of cases) {
    assert.throws(
      () => verifySignedSnapshot(signSnapshot(payload), KEYRING, options),
      ValidationError,
    );
  }
});

test("supports canonical IPv6 tuples", () => {
  const tuple = {
    sourceIp: "fd00:64::10",
    destinationIp: "fd00:80::20",
    protocol: "tcp",
    destinationPort: 8443,
  };
  const verified = verifySignedSnapshot(
    signSnapshot(snapshot({ tuples: [tuple] })),
    KEYRING,
    options,
  );
  assert.deepEqual(verified.tuples, [tuple]);
});

test("rejects IPv6 tuples when runtime has not commissioned IPv6 application", () => {
  const tuple = {
    sourceIp: "fd00:64::10",
    destinationIp: "fd00:80::20",
    protocol: "tcp",
    destinationPort: 8443,
  };
  assert.throws(
    () =>
      verifySignedSnapshot(
        signSnapshot(snapshot({ tuples: [tuple] })),
        KEYRING,
        { ...options, allowIpv6Tuples: false },
      ),
    /IPv6 tuple application is not commissioned/u,
  );
});
