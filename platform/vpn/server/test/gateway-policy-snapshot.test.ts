import { createHmac, generateKeyPairSync, sign } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  createGatewayPolicyEnvelope,
  createGatewayPolicyEnvelopeV2,
  GATEWAY_POLICY_SIGNATURE_CONTEXT,
  gatewayPolicyTupleDigest,
  verifyGatewayPolicyEnvelopeV2,
  verifyGatewayPolicyEnvelopeSignature,
} from '../src/domain/gateway-policy-snapshot.js';
import type { MlDsa65Provider, MlDsa65SignInput, MlDsa65VerifyInput } from '../src/domain/signed-envelope-v2.js';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

class DeterministicMlDsa65TestProvider implements MlDsa65Provider {
  constructor(private readonly keys: Readonly<Record<string, string>>) {}

  sign(input: MlDsa65SignInput): string {
    const key = this.keys[input.keyId];
    if (!key) throw new Error('unknown ML-DSA-65 test key');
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

const mlDsa65Provider = new DeterministicMlDsa65TestProvider({
  'ml-dsa-firewall-current': 'deterministic-gateway-policy-v2-test-key',
});

describe('gateway firewall policy snapshot producer', () => {
  it('sorts exact tuples and creates the context-separated envelope contract', () => {
    const created = createGatewayPolicyEnvelope({
      gatewayId: 'gateway-rack-a-01',
      generation: 19,
      policyEpoch: 42,
      issuedAt: '2026-07-23T05:59:00.000Z',
      expiresAt: '2026-07-23T06:04:00.000Z',
      tuples: [
        { sourceIp: '10.90.10.22', destinationIp: '10.80.0.20', protocol: 'tcp', destinationPort: 443 },
        { sourceIp: '10.90.10.21', destinationIp: '10.80.0.20', protocol: 'tcp', destinationPort: 443 },
      ],
      keyId: 'firewall-policy-2026-a',
      privateKeyPem,
    });
    expect(created.tuples.map((tuple) => tuple.sourceIp)).toEqual(['10.90.10.21', '10.90.10.22']);
    expect(created.envelope).toMatchObject({
      algorithm: 'Ed25519',
      format: 'secure-transmission.gateway-policy.v1',
      keyId: 'firewall-policy-2026-a',
    });
    expect(verifyGatewayPolicyEnvelopeSignature(created.envelope, publicKeyPem)).toBe(true);
    expect(JSON.parse(Buffer.from(created.envelope.payload, 'base64url').toString('utf8'))).toMatchObject({
      gatewayId: 'gateway-rack-a-01',
      generation: 19,
      policyEpoch: 42,
    });
    expect(gatewayPolicyTupleDigest(created.tuples)).toMatch(/^[a-f0-9]{64}$/u);
  });

  it('creates and verifies the gateway policy SignedEnvelopeV2 migration contract', () => {
    const created = createGatewayPolicyEnvelopeV2({
      gatewayId: 'gateway-rack-a-01',
      generation: 24,
      previousGeneration: 23,
      policyEpoch: 42,
      issuedAt: '2026-07-23T05:59:00.000Z',
      expiresAt: '2026-07-23T06:04:00.000Z',
      tuples: [
        { sourceIp: '10.90.10.22', destinationIp: '10.80.0.20', protocol: 'tcp', destinationPort: 443 },
        { sourceIp: '10.90.10.21', destinationIp: '10.80.0.20', protocol: 'tcp', destinationPort: 443 },
      ],
      ed25519KeyId: 'firewall-policy-ed-current',
      ed25519PrivateKeyPem: privateKeyPem,
      mlDsa65KeyId: 'ml-dsa-firewall-current',
      mlDsa65Provider,
    });

    expect(created.envelope).toMatchObject({
      format: 'secure-transmission.signed-envelope.v2',
      schemaVersion: 2,
      context: 'policy',
      generation: 24,
      previousGeneration: 23,
    });
    expect(created.tuples.map((tuple) => tuple.sourceIp)).toEqual(['10.90.10.21', '10.90.10.22']);

    const verified = verifyGatewayPolicyEnvelopeV2({
      envelope: created.envelope,
      ed25519Keys: [{ keyId: 'firewall-policy-ed-current', publicKeyPem }],
      mlDsa65Provider,
      acceptedMlDsa65KeyIds: ['ml-dsa-firewall-current'],
      expectedGatewayId: 'gateway-rack-a-01',
      minimumPolicyEpoch: 42,
      minimumGenerationExclusive: 23,
      nowMs: Date.parse('2026-07-23T06:00:00.000Z'),
    });
    expect(verified).toMatchObject({
      gatewayId: 'gateway-rack-a-01',
      generation: 24,
      policyEpoch: 42,
      ed25519KeyId: 'firewall-policy-ed-current',
      mlDsa65KeyId: 'ml-dsa-firewall-current',
      tuples: created.tuples,
    });

    expect(verifyGatewayPolicyEnvelopeV2({
      envelope: created.envelope,
      ed25519Keys: [{ keyId: 'firewall-policy-ed-current', publicKeyPem }],
      mlDsa65Provider,
      acceptedMlDsa65KeyIds: ['ml-dsa-firewall-current'],
      expectedGatewayId: 'gateway-rack-b-99',
      minimumPolicyEpoch: 42,
      minimumGenerationExclusive: 23,
      nowMs: Date.parse('2026-07-23T06:00:00.000Z'),
    })).toBeNull();
    expect(verifyGatewayPolicyEnvelopeV2({
      envelope: created.envelope,
      ed25519Keys: [{ keyId: 'firewall-policy-ed-current', publicKeyPem }],
      mlDsa65Provider,
      acceptedMlDsa65KeyIds: ['ml-dsa-firewall-current'],
      expectedGatewayId: 'gateway-rack-a-01',
      minimumPolicyEpoch: 42,
      minimumGenerationExclusive: 24,
      nowMs: Date.parse('2026-07-23T06:00:00.000Z'),
    })).toBeNull();
  });

  it('rejects duplicate, mixed-family, and noncanonical tuples', () => {
    const common = {
      gatewayId: 'gateway-rack-a-01',
      generation: 1,
      policyEpoch: 42,
      issuedAt: '2026-07-23T05:59:00.000Z',
      expiresAt: '2026-07-23T06:04:00.000Z',
      keyId: 'firewall-policy-2026-a',
      privateKeyPem,
    };
    const tuple = { sourceIp: '10.90.10.21', destinationIp: '10.80.0.20', protocol: 'tcp' as const, destinationPort: 443 };
    expect(() => createGatewayPolicyEnvelope({ ...common, tuples: [tuple, tuple] })).toThrow(/duplicate/u);
    expect(() => createGatewayPolicyEnvelope({
      ...common,
      tuples: [{ ...tuple, destinationIp: '2001:db8::1' }],
    })).toThrow(/families/u);
    expect(() => createGatewayPolicyEnvelope({
      ...common,
      tuples: [{ ...tuple, sourceIp: '010.090.010.021' }],
    })).toThrow(/invalid|noncanonical/u);
  });

  it('detects tampering', () => {
    const created = createGatewayPolicyEnvelope({
      gatewayId: 'gateway-rack-a-01',
      generation: 1,
      policyEpoch: 42,
      issuedAt: '2026-07-23T05:59:00.000Z',
      expiresAt: '2026-07-23T06:04:00.000Z',
      tuples: [],
      keyId: 'firewall-policy-2026-a',
      privateKeyPem,
    });
    const tampered = { ...created.envelope, payload: `${created.envelope.payload.slice(0, -1)}A` };
    expect(verifyGatewayPolicyEnvelopeSignature(tampered, publicKeyPem)).toBe(false);
  });

  it('rejects noncanonical base64url encodings even when decoded signature bytes match', () => {
    const created = createGatewayPolicyEnvelope({
      gatewayId: 'gateway-rack-a-01',
      generation: 1,
      policyEpoch: 42,
      issuedAt: '2026-07-23T05:59:00.000Z',
      expiresAt: '2026-07-23T06:04:00.000Z',
      tuples: [],
      keyId: 'firewall-policy-2026-a',
      privateKeyPem,
    });
    expect(verifyGatewayPolicyEnvelopeSignature({
      ...created.envelope,
      payload: `${created.envelope.payload}=`,
    }, publicKeyPem)).toBe(false);
    expect(verifyGatewayPolicyEnvelopeSignature({
      ...created.envelope,
      signature: `${created.envelope.signature}=`,
    }, publicKeyPem)).toBe(false);
  });

  it('rejects validly signed envelopes with unexpected members or unsafe key identifiers', () => {
    const created = createGatewayPolicyEnvelope({
      gatewayId: 'gateway-rack-a-01',
      generation: 1,
      policyEpoch: 42,
      issuedAt: '2026-07-23T05:59:00.000Z',
      expiresAt: '2026-07-23T06:04:00.000Z',
      tuples: [],
      keyId: 'firewall-policy-2026-a',
      privateKeyPem,
    });
    expect(verifyGatewayPolicyEnvelopeSignature({
      ...created.envelope,
      trusted: true,
    } as typeof created.envelope, publicKeyPem)).toBe(false);
    expect(verifyGatewayPolicyEnvelopeSignature({
      ...created.envelope,
      keyId: '../firewall-policy-2026-a',
    }, publicKeyPem)).toBe(false);
  });

  it('rejects valid signatures over noncanonical JSON payload bytes', () => {
    const payload = JSON.stringify({
      tuples: [],
      schemaVersion: 1,
      policyEpoch: 42,
      issuedAt: '2026-07-23T05:59:00.000Z',
      generation: 1,
      gatewayId: 'gateway-rack-a-01',
      expiresAt: '2026-07-23T06:04:00.000Z',
    }, null, 2);
    const signature = sign(
      null,
      Buffer.concat([GATEWAY_POLICY_SIGNATURE_CONTEXT, Buffer.from(payload, 'utf8')]),
      privateKey,
    ).toString('base64url');
    expect(verifyGatewayPolicyEnvelopeSignature({
      algorithm: 'Ed25519',
      format: 'secure-transmission.gateway-policy.v1',
      keyId: 'firewall-policy-2026-a',
      payload: Buffer.from(payload, 'utf8').toString('base64url'),
      signature,
    }, publicKeyPem)).toBe(false);
  });

  it('is accepted byte-for-byte by the independently deployed firewall verifier', () => {
    const created = createGatewayPolicyEnvelope({
      gatewayId: 'gateway-rack-a-01',
      generation: 23,
      policyEpoch: 42,
      issuedAt: '2026-07-23T05:59:00.000Z',
      expiresAt: '2026-07-23T06:04:00.000Z',
      tuples: [
        { sourceIp: '10.90.10.21', destinationIp: '10.80.0.20', protocol: 'tcp', destinationPort: 443 },
      ],
      keyId: 'firewall-policy-2026-a',
      privateKeyPem,
    });
    const verified = spawnSync(process.execPath, [
      join(process.cwd(), 'test', 'fixtures', 'verify-firewall-envelope.mjs'),
    ], {
      encoding: 'utf8',
      input: JSON.stringify({
        envelope: created.envelope,
        gatewayId: 'gateway-rack-a-01',
        minimumPolicyEpoch: 42,
        nowMs: Date.parse('2026-07-23T06:00:00.000Z'),
        keyring: {
          schemaVersion: 1,
          keys: [{
            keyId: 'firewall-policy-2026-a',
            algorithm: 'Ed25519',
            notBefore: '2026-01-01T00:00:00.000Z',
            notAfter: '2027-01-01T00:00:00.000Z',
            publicKeyPem,
          }],
        },
      }),
      maxBuffer: 1024 * 1024,
      timeout: 5000,
    });
    expect(verified.status, verified.stderr).toBe(0);
    expect(JSON.parse(verified.stdout)).toMatchObject({
      gatewayId: 'gateway-rack-a-01',
      generation: 23,
      policyEpoch: 42,
      tuples: created.tuples,
    });
  });
});
