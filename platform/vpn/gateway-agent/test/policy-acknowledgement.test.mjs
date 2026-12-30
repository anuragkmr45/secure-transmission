import assert from 'node:assert/strict';
import {
  createHash,
  generateKeyPairSync,
  sign,
} from 'node:crypto';
import {
  mkdtemp,
  rm,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, test } from 'node:test';
import {
  createSignedEnvelopeV2,
  SIGNED_ENVELOPE_V2_FORMAT,
  SIGNED_ENVELOPE_V2_SCHEMA_VERSION,
} from '../../shared/signed-envelope-v2.mjs';
import {
  APPLY_ACKNOWLEDGEMENT_FORMAT,
  APPLY_ACKNOWLEDGEMENT_SIGNATURE_CONTEXT,
  isUnsafeAcknowledgementFileMetadata,
  PolicyAcknowledgementReader,
  validateApplyAcknowledgementKeyring,
} from '../src/policy-acknowledgement.mjs';

const NOW = Date.parse('2026-07-23T06:00:00.000Z');
const POLICY_DIGEST = 'ab'.repeat(32);
const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const { privateKey: nextPrivateKey, publicKey: nextPublicKey } = generateKeyPairSync('ed25519');
const PRIVATE_KEY_PEM = privateKey.export({ format: 'pem', type: 'pkcs8' });
const PUBLIC_KEY_PEM = publicKey.export({ format: 'pem', type: 'spki' });
const NEXT_PUBLIC_KEY_PEM = nextPublicKey.export({ format: 'pem', type: 'spki' });
const temporaryDirectories = [];
const ML_DSA_KEY_ID = 'firewall-ack-ml-dsa-a';

afterEach(async () => {
  await Promise.all(
    temporaryDirectories.splice(0).map((directory) =>
      rm(directory, { recursive: true, force: true })),
  );
});

function canonicalJson(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') return String(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  return `{${Object.keys(value)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
    .join(',')}}`;
}

function payload(overrides = {}) {
  return {
    schemaVersion: 1,
    gatewayId: 'vpn-gw-01',
    highWaterGeneration: 7,
    generation: 7,
    policyEpoch: 42,
    policyPayloadSha256: POLICY_DIGEST,
    policyExpiresAt: '2026-07-23T06:10:00.000Z',
    kernelAppliedAt: '2026-07-23T05:59:59.000Z',
    status: 'applied',
    ...overrides,
  };
}

function envelope(value = payload(), keyId = 'firewall-ack-a', signingKey = privateKey) {
  const payloadBytes = Buffer.from(canonicalJson(value), 'utf8');
  return {
    algorithm: 'Ed25519',
    format: APPLY_ACKNOWLEDGEMENT_FORMAT,
    keyId,
    payload: payloadBytes.toString('base64url'),
    signature: sign(
      null,
      Buffer.concat([
        APPLY_ACKNOWLEDGEMENT_SIGNATURE_CONTEXT,
        payloadBytes,
      ]),
      signingKey,
    ).toString('base64url'),
  };
}

function mlDsa65Signature(input) {
  return createHash('sha256')
    .update('test-ml-dsa-65-firewall-ack\0')
    .update(input.signingMaterial)
    .update(input.keyId)
    .digest('base64url');
}

const testMlDsa65Provider = Object.freeze({
  sign: mlDsa65Signature,
  verify: (input) => input.signature === mlDsa65Signature(input),
});

function signedEnvelopeV2Options(overrides = {}) {
  return {
    mode: 'migration',
    mlDsa65Provider: testMlDsa65Provider,
    acceptedMlDsa65KeyIds: [ML_DSA_KEY_ID],
    minimumGenerationExclusive: 0,
    ...overrides,
  };
}

function envelopeV2(value = payload(), overrides = {}) {
  return createSignedEnvelopeV2({
    context: 'firewall_ack',
    generation: value.highWaterGeneration,
    previousGeneration: null,
    issuedAt: value.kernelAppliedAt,
    payload: value,
    ed25519: {
      keyId: 'firewall-ack-a',
      privateKeyPem: PRIVATE_KEY_PEM,
    },
    mlDsa65: {
      keyId: ML_DSA_KEY_ID,
      provider: testMlDsa65Provider,
    },
    ...overrides,
  });
}

function keyringFrom(entries) {
  return validateApplyAcknowledgementKeyring({
    schemaVersion: 1,
    keys: entries,
  });
}

function keyring(overrides = {}) {
  return keyringFrom([{
      keyId: 'firewall-ack-a',
      algorithm: 'Ed25519',
      notBefore: '2026-01-01T00:00:00.000Z',
      notAfter: '2027-01-01T00:00:00.000Z',
      publicKeyPem: PUBLIC_KEY_PEM,
      ...overrides,
    }]);
}

function fakeAcknowledgementMetadata(overrides = {}) {
  return {
    dev: 1,
    ino: 2,
    mode: 0o100640,
    size: 128,
    uid: 0,
    isFile: () => true,
    isSymbolicLink: () => false,
    ...overrides,
  };
}

async function fixture(value = envelope()) {
  const directory = await mkdtemp(path.join(tmpdir(), 'st-fw-ack-reader-'));
  temporaryDirectories.push(directory);
  const acknowledgementFile = path.join(directory, 'apply-ack.json');
  await writeFile(
    acknowledgementFile,
    `${canonicalJson(value)}\n`,
    'utf8',
  );
  return {
    acknowledgementFile,
    reader: new PolicyAcknowledgementReader({
      acknowledgementFile,
      gatewayId: 'vpn-gw-01',
      keyring: keyring(),
      maximumStalenessMs: 5000,
      futureClockSkewMs: 1000,
      platform: 'win32',
    }),
  };
}

function readerFor(acknowledgementFile, overrides = {}) {
  return new PolicyAcknowledgementReader({
    acknowledgementFile,
    gatewayId: 'vpn-gw-01',
    keyring: keyring(),
    maximumStalenessMs: 5000,
    futureClockSkewMs: 1000,
    platform: 'win32',
    ...overrides,
  });
}

async function read(reader, overrides = {}) {
  return reader.read({
    generation: 7,
    policyEpoch: 42,
    policyPayloadSha256: POLICY_DIGEST,
    nowMs: NOW,
    ...overrides,
  });
}

test('acknowledgement file metadata requires root-owned gateway-readable output', () => {
  assert.equal(
    isUnsafeAcknowledgementFileMetadata(
      fakeAcknowledgementMetadata(),
      'linux',
    ),
    false,
  );
  for (const metadata of [
    fakeAcknowledgementMetadata({ mode: 0o100660 }),
    fakeAcknowledgementMetadata({ mode: 0o100644 }),
    fakeAcknowledgementMetadata({ uid: 10001 }),
    fakeAcknowledgementMetadata({ size: 16_385 }),
  ]) {
    assert.equal(
      isUnsafeAcknowledgementFileMetadata(metadata, 'linux'),
      true,
    );
  }
});

test('accepts only a fresh signed acknowledgement bound to the exact policy generation, epoch, and digest', async () => {
  const { reader } = await fixture();
  const acknowledgement = await read(reader);
  assert.equal(acknowledgement.status, 'applied');
  assert.equal(acknowledgement.generation, 7);
  assert.equal(acknowledgement.policyEpoch, 42);
  assert.equal(acknowledgement.policyPayloadSha256, POLICY_DIGEST);
});

test('accepts a SignedEnvelopeV2 firewall acknowledgement with dual signatures', async () => {
  const { acknowledgementFile } = await fixture(envelopeV2());
  const reader = readerFor(acknowledgementFile, {
    signedEnvelopeV2: signedEnvelopeV2Options({
      minimumGenerationExclusive: 6,
    }),
  });

  const acknowledgement = await read(reader);

  assert.equal(acknowledgement.status, 'applied');
  assert.equal(acknowledgement.generation, 7);
  assert.equal(acknowledgement.policyEpoch, 42);
  assert.equal(acknowledgement.policyPayloadSha256, POLICY_DIGEST);
});

test('rejects legacy firewall acknowledgements in SignedEnvelopeV2 GA mode', async () => {
  const { acknowledgementFile } = await fixture(envelope());
  const reader = readerFor(acknowledgementFile, {
    signedEnvelopeV2: signedEnvelopeV2Options({
      mode: 'ga',
    }),
  });

  await assert.rejects(
    () => read(reader),
    /Production GA requires SignedEnvelopeV2 firewall acknowledgements/u,
  );
});

test('rejects SignedEnvelopeV2 acknowledgements with wrong context or stale generation', async (context) => {
  const cases = [
    {
      name: 'wrong context',
      value: () => envelopeV2(payload(), { context: 'policy' }),
      options: signedEnvelopeV2Options(),
    },
    {
      name: 'stale generation',
      value: () => envelopeV2(),
      options: signedEnvelopeV2Options({ minimumGenerationExclusive: 7 }),
    },
    {
      name: 'payload high-water mismatch',
      value: () => ({
        ...envelopeV2(payload({ highWaterGeneration: 8 }), { generation: 8 }),
        generation: 7,
        format: SIGNED_ENVELOPE_V2_FORMAT,
        schemaVersion: SIGNED_ENVELOPE_V2_SCHEMA_VERSION,
      }),
      options: signedEnvelopeV2Options(),
    },
  ];
  for (const item of cases) {
    await context.test(item.name, async () => {
      const { acknowledgementFile } = await fixture(item.value());
      const reader = readerFor(acknowledgementFile, {
        signedEnvelopeV2: item.options,
      });
      await assert.rejects(
        () => read(reader),
        (error) =>
          error.code === 'INVALID_FIREWALL_APPLY_ACKNOWLEDGEMENT',
      );
    });
  }
});

test('rejects tampering, generation replay, digest substitution, wrong gateway, and stale/future acknowledgements', async (context) => {
  const cases = [
    {
      name: 'signature tampering',
      create: () => {
        const value = envelope();
        value.signature = `${value.signature.startsWith('A') ? 'B' : 'A'}${value.signature.slice(1)}`;
        return value;
      },
      expected: {},
    },
    {
      name: 'old generation replay',
      create: () => envelope(),
      expected: { generation: 8 },
    },
    {
      name: 'digest substitution',
      create: () => envelope(payload({ policyPayloadSha256: 'cd'.repeat(32) })),
      expected: {},
    },
    {
      name: 'policy epoch substitution',
      create: () => envelope(payload({ policyEpoch: 41 })),
      expected: {},
    },
    {
      name: 'wrong gateway',
      create: () => envelope(payload({ gatewayId: 'vpn-gw-02' })),
      expected: {},
    },
    {
      name: 'stale timestamp',
      create: () => envelope(payload({ kernelAppliedAt: '2026-07-23T05:59:54.999Z' })),
      expected: {},
    },
    {
      name: 'future timestamp',
      create: () => envelope(payload({ kernelAppliedAt: '2026-07-23T06:00:01.001Z' })),
      expected: {},
    },
  ];
  for (const item of cases) {
    await context.test(item.name, async () => {
      const { reader } = await fixture(item.create());
      await assert.rejects(
        () => read(reader, item.expected),
        (error) =>
          error.code === 'INVALID_FIREWALL_APPLY_ACKNOWLEDGEMENT',
      );
    });
  }
});

test('authenticates degraded and fail-closed status without treating either as an applied policy', async () => {
  const degraded = await fixture(envelope(payload({ status: 'degraded' })));
  assert.equal((await read(degraded.reader)).status, 'degraded');

  const failClosedPayload = payload({
    highWaterGeneration: 8,
    generation: null,
    policyEpoch: null,
    policyPayloadSha256: null,
    policyExpiresAt: null,
    status: 'failClosed',
  });
  const failClosed = await fixture(envelope(failClosedPayload));
  assert.equal((await read(failClosed.reader)).status, 'failClosed');
});

test('rejects fail-closed acknowledgements that do not cover the delivered generation', async () => {
  const staleFailClosedPayload = payload({
    highWaterGeneration: 6,
    generation: null,
    policyEpoch: null,
    policyPayloadSha256: null,
    policyExpiresAt: null,
    status: 'failClosed',
  });
  const staleFailClosed = await fixture(envelope(staleFailClosedPayload));
  await assert.rejects(
    () => read(staleFailClosed.reader),
    /does not cover the delivered policy generation/u,
  );
});

test('rejects applied acknowledgements whose policy expired before kernel apply', async () => {
  const expiredAtApply = await fixture(envelope(payload({
    policyExpiresAt: '2026-07-23T05:59:58.999Z',
    kernelAppliedAt: '2026-07-23T05:59:59.000Z',
  })));
  await assert.rejects(
    () => read(expiredAtApply.reader, {
      nowMs: Date.parse('2026-07-23T05:59:58.500Z'),
    }),
    /policy expired before kernel apply/u,
  );
});

test('rejects unsafe acknowledgement reader configuration and expected policy inputs', async (context) => {
  const { acknowledgementFile } = await fixture();
  const baseConfig = {
    acknowledgementFile,
    gatewayId: 'vpn-gw-01',
    keyring: keyring(),
    maximumStalenessMs: 5000,
    futureClockSkewMs: 1000,
    platform: 'win32',
  };

  const configurationCases = [
    {
      name: 'missing staleness budget',
      config: { ...baseConfig, maximumStalenessMs: undefined },
    },
    {
      name: 'negative future clock skew',
      config: { ...baseConfig, futureClockSkewMs: -1 },
    },
    {
      name: 'unvalidated keyring',
      config: { ...baseConfig, keyring: new Map() },
    },
    {
      name: 'hand-built malformed trusted key',
      config: {
        ...baseConfig,
        keyring: new Map([[
          'firewall-ack-a',
          {
            keyId: 'firewall-ack-a',
            notBeforeMs: 0,
            notAfterMs: 1,
            publicKey: { asymmetricKeyType: 'rsa' },
          },
        ]]),
      },
    },
  ];
  for (const item of configurationCases) {
    await context.test(item.name, () => {
      assert.throws(
        () => new PolicyAcknowledgementReader(item.config),
        (error) =>
          error.code === 'INVALID_FIREWALL_APPLY_ACKNOWLEDGEMENT',
      );
    });
  }

  const { reader } = await fixture();
  const expectedInputCases = [
    {
      name: 'missing current time',
      expected: { nowMs: undefined },
    },
    {
      name: 'malformed expected digest',
      expected: { policyPayloadSha256: 'not-a-sha256' },
    },
    {
      name: 'non-positive expected generation',
      expected: { generation: 0 },
    },
  ];
  for (const item of expectedInputCases) {
    await context.test(item.name, async () => {
      await assert.rejects(
        () => read(reader, item.expected),
        (error) =>
          error.code === 'INVALID_FIREWALL_APPLY_ACKNOWLEDGEMENT',
      );
    });
  }
});

test('snapshots acknowledgement keyring trust material at reader construction', async () => {
  const maliciousNextKeyAck = await fixture(
    envelope(payload(), 'firewall-ack-a', nextPrivateKey),
  );
  const mutableKeyring = new Map([[
    'firewall-ack-a',
    {
      keyId: 'firewall-ack-a',
      notBeforeMs: Date.parse('2026-01-01T00:00:00.000Z'),
      notAfterMs: Date.parse('2027-01-01T00:00:00.000Z'),
      publicKey,
    },
  ]]);
  const reader = new PolicyAcknowledgementReader({
    acknowledgementFile: maliciousNextKeyAck.acknowledgementFile,
    gatewayId: 'vpn-gw-01',
    keyring: mutableKeyring,
    maximumStalenessMs: 5000,
    futureClockSkewMs: 1000,
    platform: 'win32',
  });

  mutableKeyring.set('firewall-ack-a', {
    keyId: 'firewall-ack-a',
    notBeforeMs: Date.parse('2026-01-01T00:00:00.000Z'),
    notAfterMs: Date.parse('2027-01-01T00:00:00.000Z'),
    publicKey: nextPublicKey,
  });

  await assert.rejects(
    () => read(reader),
    /signature verification failed/u,
  );

  await writeFile(
    maliciousNextKeyAck.acknowledgementFile,
    `${canonicalJson(envelope())}\n`,
    'utf8',
  );
  assert.equal((await read(reader)).status, 'applied');
});

test('rejects unknown and expired acknowledgement signing keys', async () => {
  const unknown = await fixture(envelope(payload(), 'untrusted-key'));
  await assert.rejects(() => read(unknown.reader), /not currently trusted/u);

  const valid = await fixture();
  valid.reader = new PolicyAcknowledgementReader({
    acknowledgementFile: valid.acknowledgementFile,
    gatewayId: 'vpn-gw-01',
    keyring: keyring({ notAfter: '2026-07-23T06:00:00.000Z' }),
    maximumStalenessMs: 5000,
    futureClockSkewMs: 1000,
    platform: 'win32',
  });
  await assert.rejects(() => read(valid.reader), /not currently trusted/u);

  const signedBeforeKeyValidity = await fixture();
  signedBeforeKeyValidity.reader = new PolicyAcknowledgementReader({
    acknowledgementFile: signedBeforeKeyValidity.acknowledgementFile,
    gatewayId: 'vpn-gw-01',
    keyring: keyring({
      notBefore: '2026-07-23T05:59:59.500Z',
    }),
    maximumStalenessMs: 5000,
    futureClockSkewMs: 1000,
    platform: 'win32',
  });
  await assert.rejects(
    () => read(signedBeforeKeyValidity.reader),
    /outside its key validity window/u,
  );
});

test('supports planned acknowledgement key rotation overlap while rejecting retired keys', async () => {
  const rotated = await fixture(envelope(payload(), 'firewall-ack-b', nextPrivateKey));
  rotated.reader = new PolicyAcknowledgementReader({
    acknowledgementFile: rotated.acknowledgementFile,
    gatewayId: 'vpn-gw-01',
    keyring: keyringFrom([
      {
        keyId: 'firewall-ack-a',
        algorithm: 'Ed25519',
        notBefore: '2026-01-01T00:00:00.000Z',
        notAfter: '2026-07-23T06:05:00.000Z',
        publicKeyPem: PUBLIC_KEY_PEM,
      },
      {
        keyId: 'firewall-ack-b',
        algorithm: 'Ed25519',
        notBefore: '2026-07-23T05:55:00.000Z',
        notAfter: '2027-01-01T00:00:00.000Z',
        publicKeyPem: NEXT_PUBLIC_KEY_PEM,
      },
    ]),
    maximumStalenessMs: 5000,
    futureClockSkewMs: 1000,
    platform: 'win32',
  });
  assert.equal((await read(rotated.reader)).status, 'applied');

  const retired = await fixture(envelope(payload(), 'firewall-ack-a'));
  retired.reader = new PolicyAcknowledgementReader({
    acknowledgementFile: retired.acknowledgementFile,
    gatewayId: 'vpn-gw-01',
    keyring: keyringFrom([
      {
        keyId: 'firewall-ack-b',
        algorithm: 'Ed25519',
        notBefore: '2026-07-23T05:55:00.000Z',
        notAfter: '2027-01-01T00:00:00.000Z',
        publicKeyPem: NEXT_PUBLIC_KEY_PEM,
      },
    ]),
    maximumStalenessMs: 5000,
    futureClockSkewMs: 1000,
    platform: 'win32',
  });
  await assert.rejects(() => read(retired.reader), /not currently trusted/u);
});

test('rejects a noncanonical on-disk envelope before signature use', async () => {
  const value = envelope();
  const { acknowledgementFile, reader } = await fixture(value);
  await writeFile(
    acknowledgementFile,
    `${JSON.stringify(value, null, 2)}\n`,
    'utf8',
  );
  await assert.rejects(() => read(reader), /not canonical JSON/u);
});

test('rejects valid signatures over noncanonical acknowledgement payload JSON bytes', async () => {
  const payloadBytes = Buffer.from(
    JSON.stringify({
      schemaVersion: 1,
      gatewayId: 'vpn-gw-01',
      highWaterGeneration: 7,
      generation: 7,
      policyEpoch: 42,
      policyPayloadSha256: POLICY_DIGEST,
      policyExpiresAt: '2026-07-23T06:10:00.000Z',
      kernelAppliedAt: '2026-07-23T05:59:59.000Z',
      status: 'applied',
    }, null, 2),
    'utf8',
  );
  const value = {
    algorithm: 'Ed25519',
    format: APPLY_ACKNOWLEDGEMENT_FORMAT,
    keyId: 'firewall-ack-a',
    payload: payloadBytes.toString('base64url'),
    signature: sign(
      null,
      Buffer.concat([
        APPLY_ACKNOWLEDGEMENT_SIGNATURE_CONTEXT,
        payloadBytes,
      ]),
      privateKey,
    ).toString('base64url'),
  };
  const { reader } = await fixture(value);

  await assert.rejects(
    () => read(reader),
    /payload is not canonical JSON/u,
  );
});

test('rejects acknowledgement files with embedded NUL bytes before parsing', async () => {
  const value = envelope();
  const { acknowledgementFile, reader } = await fixture(value);
  await writeFile(
    acknowledgementFile,
    `${canonicalJson(value)}\n\u0000`,
    'utf8',
  );
  await assert.rejects(
    () => read(reader),
    /contain text JSON only/u,
  );
});

test('rejects empty or oversized acknowledgement files before parsing', async (context) => {
  const cases = [
    {
      name: 'empty acknowledgement',
      contents: '',
    },
    {
      name: 'oversized acknowledgement',
      contents: 'x'.repeat(16_385),
    },
  ];
  for (const item of cases) {
    await context.test(item.name, async () => {
      const { acknowledgementFile, reader } = await fixture();
      await writeFile(acknowledgementFile, item.contents, 'utf8');
      await assert.rejects(
        () => read(reader),
        /root-owned regular file with only owner write and gateway read access/u,
      );
    });
  }
});
