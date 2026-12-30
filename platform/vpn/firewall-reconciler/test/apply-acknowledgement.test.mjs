import assert from "node:assert/strict";
import { createHash, verify } from "node:crypto";
import {
  mkdir,
  mkdtemp,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, test } from "node:test";
import {
  APPLY_ACKNOWLEDGEMENT_SIGNATURE_CONTEXT,
  ApplyAcknowledgementPublisher,
  canonicalJson,
  isUnsafeAcknowledgementFileMetadata,
  isUnsafeAcknowledgementPrivateKeyFileMetadata,
  policyPayloadSha256,
  readAcknowledgementPrivateKeyFile,
} from "../src/index.mjs";
import {
  NOW,
  PRIVATE_KEY_PEM,
  PUBLIC_KEY_PEM,
} from "./helpers.mjs";
import {
  SIGNED_ENVELOPE_V2_FORMAT,
  verifySignedEnvelopeV2,
} from "../../shared/signed-envelope-v2.mjs";

const temporaryDirectories = [];
const ML_DSA_KEY_ID = "firewall-ack-ml-dsa-a";
afterEach(async () => {
  await Promise.all(
    temporaryDirectories.splice(0).map((directory) =>
      rm(directory, { recursive: true, force: true }),
    ),
  );
});

function mlDsa65Signature(input) {
  return createHash("sha256")
    .update("test-ml-dsa-65-firewall-ack\0")
    .update(input.signingMaterial)
    .update(input.keyId)
    .digest("base64url");
}

const testMlDsa65Provider = Object.freeze({
  sign: mlDsa65Signature,
  verify: (input) => input.signature === mlDsa65Signature(input),
});

async function fixture() {
  const directory = await mkdtemp(path.join(tmpdir(), "st-fw-ack-publisher-"));
  temporaryDirectories.push(directory);
  const acknowledgementFile = path.join(directory, "apply-ack.json");
  return {
    acknowledgementFile,
    publisher: new ApplyAcknowledgementPublisher({
      gatewayId: "gateway-a",
      keyId: "firewall-ack-a",
      privateKeyPem: PRIVATE_KEY_PEM,
      acknowledgementFile,
      platform: "win32",
    }),
  };
}

async function readVerified(filename) {
  const raw = await readFile(filename, "utf8");
  const envelope = JSON.parse(raw);
  assert.equal(raw, `${canonicalJson(envelope)}\n`);
  const payloadBytes = Buffer.from(envelope.payload, "base64url");
  assert.equal(
    verify(
      null,
      Buffer.concat([
        APPLY_ACKNOWLEDGEMENT_SIGNATURE_CONTEXT,
        payloadBytes,
      ]),
      PUBLIC_KEY_PEM,
      Buffer.from(envelope.signature, "base64url"),
    ),
    true,
  );
  return JSON.parse(payloadBytes.toString("utf8"));
}

function appliedState(overrides = {}) {
  return {
    schemaVersion: 3,
    gatewayId: "gateway-a",
    highWaterGeneration: 7,
    phase: "applied",
    appliedGeneration: 7,
    appliedExpiresAt: "2026-07-23T06:09:00.000Z",
    appliedPolicyEpoch: 42,
    appliedPolicyPayloadSha256: "ab".repeat(32),
    appliedTuples: [],
    pendingConntrackDeletes: [],
    ...overrides,
  };
}

function policyEnvelope(overrides = {}) {
  const payload = Buffer.from(canonicalJson({
    schemaVersion: 1,
    gatewayId: "gateway-a",
    generation: 7,
    policyEpoch: 42,
    issuedAt: "2026-07-23T05:59:00.000Z",
    expiresAt: "2026-07-23T06:09:00.000Z",
    tuples: [],
  }), "utf8").toString("base64url");
  return {
    algorithm: "Ed25519",
    format: "secure-transmission.gateway-policy.v1",
    keyId: "policy-2026-a",
    payload,
    signature: Buffer.alloc(64, 17).toString("base64url"),
    ...overrides,
  };
}

test("policy payload digest requires an exact bounded signed-policy envelope", () => {
  const envelope = policyEnvelope();
  assert.match(policyPayloadSha256(envelope), /^[a-f0-9]{64}$/);

  const cases = [
    { ...envelope, extra: true },
    { ...envelope, algorithm: "EdDSA" },
    { ...envelope, format: "secure-transmission.gateway-policy.v2" },
    { ...envelope, keyId: "../policy" },
    { ...envelope, payload: `${envelope.payload}=` },
    { ...envelope, payload: Buffer.alloc((16 * 1024 * 1024) + 1).toString("base64url") },
    { ...envelope, signature: Buffer.alloc(63, 17).toString("base64url") },
  ];
  for (const item of cases) {
    assert.throws(
      () => policyPayloadSha256(item),
      /signed policy envelope/u,
    );
  }
});

function fakeKeyMetadata(overrides = {}) {
  return {
    dev: 1,
    ino: 2,
    mode: 0o100600,
    size: 128,
    uid: 10001,
    isFile: () => true,
    isSymbolicLink: () => false,
    ...overrides,
  };
}

function fakeAcknowledgementMetadata(overrides = {}) {
  return {
    dev: 1,
    ino: 2,
    mode: 0o100640,
    size: 128,
    uid: 10001,
    isFile: () => true,
    isSymbolicLink: () => false,
    ...overrides,
  };
}

test("acknowledgement private-key loader enforces private opened-file metadata", async () => {
  assert.equal(
    isUnsafeAcknowledgementPrivateKeyFileMetadata(fakeKeyMetadata(), {
      platform: "linux",
      effectiveUid: 10001,
    }),
    false,
  );
  assert.equal(
    isUnsafeAcknowledgementPrivateKeyFileMetadata(
      fakeKeyMetadata({ mode: 0o100640 }),
      {
        platform: "linux",
        effectiveUid: 10001,
      },
    ),
    true,
  );
  assert.equal(
    isUnsafeAcknowledgementPrivateKeyFileMetadata(
      fakeKeyMetadata({ uid: 10002 }),
      {
        platform: "linux",
        effectiveUid: 10001,
      },
    ),
    true,
  );

  const directory = await mkdtemp(path.join(tmpdir(), "st-fw-ack-key-"));
  temporaryDirectories.push(directory);
  const keyFile = path.join(directory, "firewall-ack-private-key.pem");
  await writeFile(keyFile, PRIVATE_KEY_PEM, "utf8");
  assert.equal(
    await readAcknowledgementPrivateKeyFile(keyFile, {
      platform: "win32",
    }),
    PRIVATE_KEY_PEM,
  );
});

test("acknowledgement file metadata permits gateway read but rejects modification by non-owners", () => {
  assert.equal(
    isUnsafeAcknowledgementFileMetadata(fakeAcknowledgementMetadata(), {
      platform: "linux",
      effectiveUid: 10001,
    }),
    false,
  );
  for (const metadata of [
    fakeAcknowledgementMetadata({ mode: 0o100660 }),
    fakeAcknowledgementMetadata({ mode: 0o100644 }),
    fakeAcknowledgementMetadata({ uid: 10002 }),
    fakeAcknowledgementMetadata({ size: 16_385 }),
  ]) {
    assert.equal(
      isUnsafeAcknowledgementFileMetadata(metadata, {
        platform: "linux",
        effectiveUid: 10001,
      }),
      true,
    );
  }
});

test("durably publishes a signed exact-generation applied acknowledgement", async () => {
  const context = await fixture();
  await context.publisher.publish(appliedState(), NOW);
  const payload = await readVerified(context.acknowledgementFile);
  assert.deepEqual(payload, {
    schemaVersion: 1,
    gatewayId: "gateway-a",
    highWaterGeneration: 7,
    generation: 7,
    policyEpoch: 42,
    policyPayloadSha256: "ab".repeat(32),
    policyExpiresAt: "2026-07-23T06:09:00.000Z",
    kernelAppliedAt: "2026-07-23T06:00:00.000Z",
    status: "applied",
  });
});

test("durably publishes a SignedEnvelopeV2 firewall acknowledgement when commissioned", async () => {
  const directory = await mkdtemp(path.join(tmpdir(), "st-fw-ack-v2-"));
  temporaryDirectories.push(directory);
  const acknowledgementFile = path.join(directory, "apply-ack.json");
  const publisher = new ApplyAcknowledgementPublisher({
    gatewayId: "gateway-a",
    keyId: "firewall-ack-a",
    privateKeyPem: PRIVATE_KEY_PEM,
    acknowledgementFile,
    platform: "win32",
    signedEnvelopeV2: {
      mlDsa65KeyId: ML_DSA_KEY_ID,
      mlDsa65Provider: testMlDsa65Provider,
      previousGeneration: 6,
    },
  });

  const published = await publisher.publish(appliedState(), NOW);
  const raw = await readFile(acknowledgementFile, "utf8");
  const envelope = JSON.parse(raw);
  assert.equal(raw, `${canonicalJson(envelope)}\n`);
  assert.equal(published.format, SIGNED_ENVELOPE_V2_FORMAT);
  const verified = verifySignedEnvelopeV2(envelope, {
    expectedContext: "firewall_ack",
    ed25519Keys: [{
      keyId: "firewall-ack-a",
      publicKeyPem: PUBLIC_KEY_PEM,
    }],
    mlDsa65Provider: testMlDsa65Provider,
    acceptedMlDsa65KeyIds: [ML_DSA_KEY_ID],
    minimumGenerationExclusive: 6,
  });

  assert.equal(verified.envelope.generation, 7);
  assert.equal(verified.envelope.previousGeneration, 6);
  assert.equal(verified.envelope.payload.status, "applied");
  assert.equal(verified.envelope.payload.policyEpoch, 42);
});

test("failed acknowledgement publish does not poison later fail-closed publication", async () => {
  const directory = await mkdtemp(path.join(tmpdir(), "st-fw-ack-recovery-"));
  temporaryDirectories.push(directory);
  const acknowledgementFile = path.join(directory, "missing", "apply-ack.json");
  const publisher = new ApplyAcknowledgementPublisher({
    gatewayId: "gateway-a",
    keyId: "firewall-ack-a",
    privateKeyPem: PRIVATE_KEY_PEM,
    acknowledgementFile,
    platform: "win32",
  });

  await assert.rejects(
    () => publisher.publish(appliedState(), NOW),
    /firewall acknowledgement directory is unavailable/u,
  );
  await mkdir(path.dirname(acknowledgementFile));
  await publisher.publish({
    ...appliedState(),
    highWaterGeneration: 8,
    phase: "failClosed",
    appliedGeneration: null,
    appliedExpiresAt: null,
    appliedPolicyEpoch: null,
    appliedPolicyPayloadSha256: null,
    appliedTuples: [],
    pendingConntrackDeletes: [],
  }, NOW + 1);

  const failClosed = await readVerified(acknowledgementFile);
  assert.equal(failClosed.status, "failClosed");
  assert.equal(failClosed.highWaterGeneration, 8);
  assert.equal(failClosed.generation, null);
  assert.equal(failClosed.policyEpoch, null);
});

test("publishes degraded and fail-closed states instead of a false healthy acknowledgement", async () => {
  const context = await fixture();
  await context.publisher.publish(
    appliedState({
      pendingConntrackDeletes: [{
        sourceIp: "10.64.0.10",
        destinationIp: "10.80.0.20",
        protocol: "tcp",
        destinationPort: 443,
      }],
    }),
    NOW,
  );
  assert.equal(
    (await readVerified(context.acknowledgementFile)).status,
    "degraded",
  );

  await context.publisher.publish({
    ...appliedState(),
    highWaterGeneration: 8,
    phase: "failClosed",
    appliedGeneration: null,
    appliedExpiresAt: null,
    appliedPolicyEpoch: null,
    appliedPolicyPayloadSha256: null,
    appliedTuples: [],
    pendingConntrackDeletes: [],
  }, NOW + 1);
  const failClosed = await readVerified(context.acknowledgementFile);
  assert.equal(failClosed.status, "failClosed");
  assert.equal(failClosed.generation, null);
  assert.equal(failClosed.policyEpoch, null);
  assert.equal(failClosed.policyPayloadSha256, null);
});

test("publishes reserved state as fail-closed while validating retained cleanup tuples", async () => {
  const context = await fixture();
  await context.publisher.publish({
    ...appliedState({
      highWaterGeneration: 8,
      phase: "reserved",
      pendingConntrackDeletes: [{
        sourceIp: "10.64.0.10",
        destinationIp: "10.80.0.20",
        protocol: "tcp",
        destinationPort: 443,
      }],
    }),
  }, NOW);
  const reserved = await readVerified(context.acknowledgementFile);
  assert.equal(reserved.status, "failClosed");
  assert.equal(reserved.highWaterGeneration, 8);
  assert.equal(reserved.generation, null);
  assert.equal(reserved.policyEpoch, null);
});

test("refuses to sign reserved acknowledgements with inconsistent retained policy material", async () => {
  const context = await fixture();
  for (const override of [
    { appliedGeneration: 9 },
    { appliedExpiresAt: null },
    { appliedPolicyEpoch: null },
    { appliedPolicyPayloadSha256: null },
    {
      appliedPolicyEpoch: null,
      appliedPolicyPayloadSha256: null,
      appliedTuples: [{
        sourceIp: "10.64.0.10",
        destinationIp: "10.80.0.20",
        protocol: "tcp",
        destinationPort: 443,
      }],
    },
  ]) {
    await assert.rejects(
      () => context.publisher.publish(
        appliedState({
          highWaterGeneration: 8,
          phase: "reserved",
          ...override,
        }),
        NOW,
      ),
      /reserved firewall acknowledgement has inconsistent retained policy material/u,
    );
  }

  await assert.rejects(
    () => context.publisher.publish(
      appliedState({
        highWaterGeneration: 8,
        phase: "reserved",
        appliedPolicyPayloadSha256: "not-a-digest",
      }),
      NOW,
    ),
    /reserved firewall acknowledgement has invalid retained policy binding/u,
  );
});

test("refuses to sign an applied state without an exact policy epoch and payload digest", async () => {
  const context = await fixture();
  await assert.rejects(
    () => context.publisher.publish(
      appliedState({ appliedPolicyEpoch: null }),
      NOW,
    ),
    /lacks an exact policy payload binding/u,
  );
  await assert.rejects(
    () => context.publisher.publish(
      appliedState({ appliedPolicyPayloadSha256: null }),
      NOW,
    ),
    /lacks an exact policy payload binding/u,
  );
});

test("refuses to sign applied acknowledgements with unsafe or expired apply times", async () => {
  const context = await fixture();
  await assert.rejects(
    () => context.publisher.publish(
      appliedState(),
      NOW + 0.5,
    ),
    /kernel apply time is invalid/u,
  );
  await assert.rejects(
    () => context.publisher.publish(
      appliedState({
        appliedExpiresAt: "2026-07-23T06:00:00.000Z",
      }),
      NOW,
    ),
    /cannot sign an expired applied policy/u,
  );

  await context.publisher.publish(
    {
      ...appliedState(),
      highWaterGeneration: 8,
      phase: "failClosed",
      appliedGeneration: null,
      appliedExpiresAt: null,
      appliedPolicyEpoch: null,
      appliedPolicyPayloadSha256: null,
      appliedTuples: [],
      pendingConntrackDeletes: [],
    },
    NOW,
  );
  assert.equal(
    (await readVerified(context.acknowledgementFile)).status,
    "failClosed",
  );
});

test("refuses to sign malformed or contradictory firewall states", async () => {
  const context = await fixture();
  await assert.rejects(
    () => context.publisher.publish(
      appliedState({ schemaVersion: 2 }),
      NOW,
    ),
    /different gateway or schema version/u,
  );
  await assert.rejects(
    () => context.publisher.publish(
      { ...appliedState(), unsignedLegacyPolicyPayload: true },
      NOW,
    ),
    /invalid schema/u,
  );
  const missingPolicyDigest = appliedState();
  delete missingPolicyDigest.appliedPolicyPayloadSha256;
  await assert.rejects(
    () => context.publisher.publish(missingPolicyDigest, NOW),
    /invalid schema/u,
  );
  await assert.rejects(
    () => context.publisher.publish(
      appliedState({ pendingConntrackDeletes: "not-an-array" }),
      NOW,
    ),
    /pendingConntrackDeletes must be an array/u,
  );
  await assert.rejects(
    () => context.publisher.publish(
      appliedState({
        appliedTuples: [{
          sourceIp: "10.064.0.10",
          destinationIp: "10.80.0.20",
          protocol: "tcp",
          destinationPort: 443,
        }],
      }),
      NOW,
    ),
    /appliedTuples contains an invalid tuple/u,
  );
  await assert.rejects(
    () => context.publisher.publish(
      {
        ...appliedState(),
        phase: "failClosed",
        pendingConntrackDeletes: [],
      },
      NOW,
    ),
    /fail-closed firewall acknowledgement cannot contain applied policy material/u,
  );
});

test("refuses to sign duplicate applied or cleanup tuple state", async () => {
  const context = await fixture();
  const tuple = {
    sourceIp: "10.64.0.10",
    destinationIp: "10.80.0.20",
    protocol: "tcp",
    destinationPort: 443,
  };
  await assert.rejects(
    () => context.publisher.publish(
      appliedState({ appliedTuples: [tuple, { ...tuple }] }),
      NOW,
    ),
    /appliedTuples contains duplicate tuple/u,
  );
  await assert.rejects(
    () => context.publisher.publish(
      appliedState({ pendingConntrackDeletes: [tuple, { ...tuple }] }),
      NOW,
    ),
    /pendingConntrackDeletes contains duplicate tuple/u,
  );
});

test("ACK lifetime cannot extend beyond the whole-second nftables cutoff", async () => {
  const { publisher, acknowledgementFile } = await fixture();
  const state = appliedState({ appliedExpiresAt: "2026-07-23T06:09:00.999Z" });
  const cutoff = Date.parse("2026-07-23T06:09:00.000Z");
  await publisher.publish(state, cutoff - 1);
  assert.equal((await readVerified(acknowledgementFile)).policyExpiresAt, new Date(cutoff).toISOString());
  await assert.rejects(publisher.publish(state, cutoff));
});
