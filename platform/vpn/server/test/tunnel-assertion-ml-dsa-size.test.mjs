import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { decodeTunnelAssertionV2Envelope, encodeTunnelAssertionV2Envelope, issueTunnelAssertionV2, verifyTunnelAssertion } from '../src/domain/tunnel-assertion.ts';

const ed = generateKeyPairSync('ed25519');
const signing = { keyId: 'wire-ed25519', privateKeyPem: ed.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(), publicKeyPem: ed.publicKey.export({ type: 'spki', format: 'pem' }).toString() };
const now = new Date('2026-10-24T10:00:00Z');
const input = { userId: '11111111-1111-4111-8111-111111111111', userAuthEpoch: 1,
  deviceId: '22222222-2222-4222-8222-222222222222', applicationId: '33333333-3333-4333-8333-333333333333',
  certificateThumbprintSha256: 'a'.repeat(64), tunnelInstanceId: '44444444-4444-4444-8444-444444444444',
  clientNonce: Buffer.alloc(32, 8).toString('base64url'), gatewayId: 'gateway-test',
  mfaAuthTime: new Date(now.getTime() - 1000), authenticationMethods: ['pwd', 'totp'],
  policyGeneration: 2, sourceZone: 'test_clients', protectedNetworks: ['10.80.0.0/24'], protectedDnsServers: ['10.80.0.53'] };
const binding = { gatewayId: input.gatewayId, deviceId: input.deviceId, applicationId: input.applicationId,
  certificateThumbprintSha256: input.certificateThumbprintSha256, tunnelInstanceId: input.tunnelInstanceId,
  clientNonce: input.clientNonce, protectedNetworks: input.protectedNetworks, protectedDnsServers: input.protectedDnsServers };

// This provider tests realistic wire size only. Cryptographic ML-DSA execution
// is a separate test below when the existing Node runtime supports it.
function sizeSignature(value) {
  const bytes = Buffer.alloc(3309, 7); createHash('sha256').update(value.signingMaterial).digest().copy(bytes);
  return bytes.toString('base64url');
}
const sizedProvider = { sign: sizeSignature, verify: (value) => value.signature === sizeSignature(value) };
function profiles(provider) {
  return {
    issue: { ...signing, signedEnvelopeV2: { mlDsa65KeyId: 'wire-ml-dsa-65', mlDsa65Provider: provider, previousGeneration: 1 } },
    verify: { ...signing, acceptanceMode: 'ga', signedEnvelopeV2: { mlDsa65Provider: provider, acceptedMlDsa65KeyIds: ['wire-ml-dsa-65'], minimumGenerationExclusive: 1 } },
  };
}

describe('actual ML-DSA-65 tunnel assertion wire capacity', () => {
  it('issues, decodes and verifies a full 3309-byte signature rather than a short digest fixture', async () => {
    const profile = profiles(sizedProvider);
    const issued = await issueTunnelAssertionV2(input, profile.issue, now);
    expect(Buffer.byteLength(issued.token)).toBeGreaterThan(4096);
    expect(Buffer.byteLength(issued.token)).toBeLessThanOrEqual(32 * 1024);
    const envelope = decodeTunnelAssertionV2Envelope(issued.token);
    expect(Buffer.from(envelope.signatures.find((entry) => entry.algorithm === 'ML-DSA-65').signature, 'base64url')).toHaveLength(3309);
    expect((await verifyTunnelAssertion(issued.token, profile.verify, binding, now)).deviceId).toBe(input.deviceId);
  });

  it('still rejects assertions over the complete 32 KiB wire bound', async () => {
    const oversized = profiles({ sign: () => Buffer.alloc(25 * 1024, 1).toString('base64url'), verify: () => true });
    await expect(issueTunnelAssertionV2(input, oversized.issue, now)).rejects.toMatchObject({ code: 'INVALID_TUNNEL_ASSERTION_INPUT' });
    expect(() => decodeTunnelAssertionV2Envelope(`stv2.${'A'.repeat(32 * 1024)}`)).toThrow();
  });

  let keys;
  try { keys = generateKeyPairSync('ml-dsa-65'); } catch { /* Node 22 must retain the external approved provider. */ }
  it.skipIf(!keys)('uses the existing runtime real ML-DSA-65 signing and verifies tamper rejection', async () => {
    const provider = { sign: (value) => sign(null, value.signingMaterial, keys.privateKey).toString('base64url'),
      verify: (value) => verify(null, value.signingMaterial, keys.publicKey, Buffer.from(value.signature, 'base64url')) };
    const profile = profiles(provider);
    const issued = await issueTunnelAssertionV2(input, profile.issue, now);
    expect((await verifyTunnelAssertion(issued.token, profile.verify, binding, now)).gatewayId).toBe(input.gatewayId);
    const envelope = decodeTunnelAssertionV2Envelope(issued.token);
    const signature = envelope.signatures.find((entry) => entry.algorithm === 'ML-DSA-65');
    expect(Buffer.from(signature.signature, 'base64url')).toHaveLength(3309);
    const bytes = Buffer.from(signature.signature, 'base64url'); bytes[0] ^= 1; signature.signature = bytes.toString('base64url');
    await expect(verifyTunnelAssertion(encodeTunnelAssertionV2Envelope(envelope), profile.verify, binding, now)).rejects.toMatchObject({ code: 'INVALID_TUNNEL_ASSERTION' });
  });
});
