import { createHmac, generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  assertFabricEnvelopeAllowedForMode,
  createSignedEnvelopeV2,
  type MlDsa65Provider,
  type MlDsa65SignInput,
  type MlDsa65VerifyInput,
  type SignedEnvelopeV2,
  verifySignedEnvelopeV2,
} from '../src/domain/signed-envelope-v2.js';
import type { JsonObject } from '../src/types.js';

function ed25519KeyPair(keyId: string) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    keyId,
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  };
}

class DeterministicMlDsa65TestProvider implements MlDsa65Provider {
  constructor(private readonly keys: Readonly<Record<string, string>>) {}

  sign(input: MlDsa65SignInput): string {
    const key = this.keys[input.keyId];
    if (!key) throw new Error(`unknown ML-DSA-65 test key ${input.keyId}`);
    return this.digest(input, key);
  }

  verify(input: MlDsa65VerifyInput): boolean {
    const key = this.keys[input.keyId];
    if (!key) return false;
    return this.digest(input, key) === input.signature;
  }

  private digest(input: MlDsa65SignInput, key: string): string {
    return createHmac('sha256', key)
      .update(input.context, 'utf8')
      .update('\0')
      .update(String(input.generation), 'utf8')
      .update('\0')
      .update(input.payloadDigestSha256, 'utf8')
      .update('\0')
      .update(input.signingMaterial)
      .digest('base64url');
  }
}

const currentEd25519 = ed25519KeyPair('ed-current');
const nextEd25519 = ed25519KeyPair('ed-next');
const mlDsa65Provider = new DeterministicMlDsa65TestProvider({
  'ml-current': 'deterministic-test-ml-dsa-current',
  'ml-next': 'deterministic-test-ml-dsa-next',
});

const payload = {
  gatewayId: 'gateway-rack-a-01',
  generation: 42,
  tuples: [
    {
      sourceIp: '10.90.10.21',
      destinationIp: '10.60.10.20',
      protocol: 'tcp',
      destinationPort: 443,
    },
  ],
} satisfies JsonObject;

function signedPolicyEnvelope(overrides: Partial<Parameters<typeof createSignedEnvelopeV2>[0]> = {}) {
  return createSignedEnvelopeV2({
    context: 'policy',
    generation: 42,
    previousGeneration: 41,
    issuedAt: '2026-07-27T00:00:00.000Z',
    payload,
    ed25519: {
      keyId: currentEd25519.keyId,
      privateKeyPem: currentEd25519.privateKeyPem,
    },
    mlDsa65: {
      keyId: 'ml-current',
      provider: mlDsa65Provider,
    },
    ...overrides,
  });
}

function verifyPolicyEnvelope(value: unknown) {
  return verifySignedEnvelopeV2(value, {
    expectedContext: 'policy',
    ed25519Keys: [
      { keyId: currentEd25519.keyId, publicKeyPem: currentEd25519.publicKeyPem },
      { keyId: nextEd25519.keyId, publicKeyPem: nextEd25519.publicKeyPem },
    ],
    mlDsa65Provider,
    acceptedMlDsa65KeyIds: ['ml-current', 'ml-next'],
    minimumGenerationExclusive: 41,
  });
}

describe('SignedEnvelopeV2', () => {
  it('creates and verifies a context-separated dual-signature envelope', () => {
    const envelope = signedPolicyEnvelope();
    expect(envelope).toMatchObject({
      format: 'secure-transmission.signed-envelope.v2',
      schemaVersion: 2,
      context: 'policy',
      generation: 42,
      previousGeneration: 41,
    });
    expect(envelope.signatures.map((signature) => signature.algorithm).sort()).toEqual(['Ed25519', 'ML-DSA-65']);

    const verified = verifyPolicyEnvelope(envelope);
    expect(verified.ed25519KeyId).toBe('ed-current');
    expect(verified.mlDsa65KeyId).toBe('ml-current');
    expect(verified.signingMaterialSha256).toMatch(/^[a-f0-9]{64}$/u);
  });

  it('rejects an envelope unless both Ed25519 and ML-DSA-65 signatures are present', () => {
    const envelope = signedPolicyEnvelope();
    const missingMlDsa = {
      ...envelope,
      signatures: envelope.signatures.filter((signature) => signature.algorithm === 'Ed25519'),
    };
    expect(() => verifyPolicyEnvelope(missingMlDsa)).toThrow(/exactly two signatures/u);

    const duplicateClassical = {
      ...envelope,
      signatures: envelope.signatures.map((signature) => ({ ...signature, algorithm: 'Ed25519' })),
    };
    expect(() => verifyPolicyEnvelope(duplicateClassical)).toThrow(/one Ed25519 and one ML-DSA-65/u);
  });

  it('rejects context confusion even when payload and signatures are otherwise intact', () => {
    const envelope = signedPolicyEnvelope();
    expect(() => verifySignedEnvelopeV2(envelope, {
      expectedContext: 'firewall_ack',
      ed25519Keys: [{ keyId: currentEd25519.keyId, publicKeyPem: currentEd25519.publicKeyPem }],
      mlDsa65Provider,
      acceptedMlDsa65KeyIds: ['ml-current'],
    })).toThrow(/context mismatch/u);
  });

  it('rejects payload and digest tampering', () => {
    const envelope = signedPolicyEnvelope();
    expect(() => verifyPolicyEnvelope({
      ...envelope,
      payload: { ...envelope.payload, gatewayId: 'gateway-rack-b-99' },
    })).toThrow(/payload digest mismatch/u);

    expect(() => verifyPolicyEnvelope({
      ...envelope,
      payloadDigestSha256: '0'.repeat(64),
    })).toThrow(/payload digest mismatch/u);
  });

  it('supports current/next key overlap without resetting generation', () => {
    const envelope = signedPolicyEnvelope({
      generation: 43,
      previousGeneration: 42,
      ed25519: {
        keyId: nextEd25519.keyId,
        privateKeyPem: nextEd25519.privateKeyPem,
      },
      mlDsa65: {
        keyId: 'ml-next',
        provider: mlDsa65Provider,
      },
    });

    const verified = verifySignedEnvelopeV2(envelope, {
      expectedContext: 'policy',
      ed25519Keys: [
        { keyId: currentEd25519.keyId, publicKeyPem: currentEd25519.publicKeyPem },
        { keyId: nextEd25519.keyId, publicKeyPem: nextEd25519.publicKeyPem },
      ],
      mlDsa65Provider,
      acceptedMlDsa65KeyIds: ['ml-current', 'ml-next'],
      minimumGenerationExclusive: 42,
    });
    expect(verified.ed25519KeyId).toBe('ed-next');
    expect(verified.mlDsa65KeyId).toBe('ml-next');
    expect(verified.envelope.previousGeneration).toBe(42);
  });

  it('preserves anti-rollback generation high-water checks', () => {
    const envelope = signedPolicyEnvelope();
    expect(() => verifySignedEnvelopeV2(envelope, {
      expectedContext: 'policy',
      ed25519Keys: [{ keyId: currentEd25519.keyId, publicKeyPem: currentEd25519.publicKeyPem }],
      mlDsa65Provider,
      acceptedMlDsa65KeyIds: ['ml-current'],
      minimumGenerationExclusive: 42,
    })).toThrow(/high-water/u);
  });

  it('rejects unknown ML-DSA-65 keys even when the signature bytes are well formed', () => {
    const envelope = signedPolicyEnvelope();
    expect(() => verifySignedEnvelopeV2(envelope, {
      expectedContext: 'policy',
      ed25519Keys: [{ keyId: currentEd25519.keyId, publicKeyPem: currentEd25519.publicKeyPem }],
      mlDsa65Provider,
      acceptedMlDsa65KeyIds: ['ml-next'],
    })).toThrow(/ML-DSA-65 key ID is not accepted/u);
  });

  it('keeps V1 readable only during migration and requires V2 for GA', () => {
    const legacyGatewayPolicy = {
      algorithm: 'Ed25519',
      format: 'secure-transmission.gateway-policy.v1',
      keyId: 'firewall-policy-2026-a',
      payload: 'eyJzY2hlbWFWZXJzaW9uIjoxfQ',
      signature: 'c2lnbmF0dXJl',
    };
    expect(() => assertFabricEnvelopeAllowedForMode(legacyGatewayPolicy, 'migration')).not.toThrow();
    expect(() => assertFabricEnvelopeAllowedForMode(legacyGatewayPolicy, 'ga')).toThrow(/requires SignedEnvelopeV2/u);

    const envelope = signedPolicyEnvelope();
    expect(() => assertFabricEnvelopeAllowedForMode(envelope, 'ga')).not.toThrow();
  });

  it('rejects non-JSON payload values before signing', () => {
    expect(() => signedPolicyEnvelope({
      payload: {
        good: 'value',
        bad: undefined,
      } as unknown as SignedEnvelopeV2['payload'],
    })).toThrow(/non-JSON/u);
  });
});
