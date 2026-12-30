import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { importPKCS8, SignJWT } from 'jose';
import { describe, expect, it } from 'vitest';
import { DomainError } from '../src/errors.js';
import {
  decodeTunnelAssertionV2Envelope,
  encodeTunnelAssertionV2Envelope,
  issueTunnelAssertion,
  issueTunnelAssertionV2,
  isTunnelAssertionV2Token,
  tunnelClientNonceDigest,
  verifyTunnelAssertion,
  type TunnelAssertionIssueInput,
  type TunnelAssertionSigningProfile,
} from '../src/domain/tunnel-assertion.js';
import type { MlDsa65SignInput, MlDsa65VerifyInput } from '../src/domain/signed-envelope-v2.js';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const signingProfile: TunnelAssertionSigningProfile = {
  privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  keyId: 'tunnel-assertion-test-2026-01',
};
const mlDsa65KeyId = 'tunnel-assertion-ml-dsa-test-2026-01';
const mlDsa65Provider = {
  sign(input: MlDsa65SignInput): string {
    return mlDsa65Digest(input);
  },
  verify(input: MlDsa65VerifyInput): boolean {
    return input.signature === mlDsa65Digest(input);
  },
};
const now = new Date('2026-07-23T12:00:00.000Z');
const nonce = randomBytes(32).toString('base64url');
const input: TunnelAssertionIssueInput = {
  userId: '11111111-1111-4111-8111-111111111111',
  userAuthEpoch: 7,
  deviceId: '22222222-2222-4222-8222-222222222222',
  applicationId: '77777777-7777-4777-8777-777777777777',
  certificateThumbprintSha256: 'AA:'.repeat(31) + 'AA',
  tunnelInstanceId: '33333333-3333-4333-8333-333333333333',
  clientNonce: nonce,
  gatewayId: 'gateway-rack-a-01',
  mfaAuthTime: new Date('2026-07-23T11:59:30.000Z'),
  authenticationMethods: ['pwd', 'totp'],
  policyGeneration: 42,
  sourceZone: 'office_clients',
  protectedNetworks: ['10.80.0.0/24'],
  protectedDnsServers: ['10.80.0.53'],
};

const protectedInfrastructureBinding = {
  protectedNetworks: input.protectedNetworks,
  protectedDnsServers: input.protectedDnsServers,
};

function mlDsa65Digest(input: MlDsa65SignInput): string {
  return createHash('sha256')
    .update('test-ml-dsa-65-tunnel-assertion\0')
    .update(input.signingMaterial)
    .update(input.context)
    .update(input.keyId)
    .digest('base64url');
}

function v2IssueProfile(previousGeneration: number | null = 41) {
  return {
    ...signingProfile,
    signedEnvelopeV2: {
      mlDsa65KeyId,
      mlDsa65Provider,
      previousGeneration,
    },
  };
}

function v2VerifyProfile(minimumGenerationExclusive = 0) {
  return {
    publicKeyPem: signingProfile.publicKeyPem,
    keyId: signingProfile.keyId,
    signedEnvelopeV2: {
      mlDsa65Provider,
      acceptedMlDsa65KeyIds: [mlDsa65KeyId],
      minimumGenerationExclusive,
    },
  };
}

async function signedAssertionWithClaims(
  overrides: Record<string, unknown>,
  issuedAt = now,
): Promise<string> {
  const privateKey = await importPKCS8(signingProfile.privateKeyPem, 'EdDSA');
  const issuedAtSeconds = Math.floor(issuedAt.getTime() / 1000);
  return new SignJWT({
    user_auth_epoch: input.userAuthEpoch,
    device_id: input.deviceId,
    application_id: input.applicationId,
    certificate_thumbprint_sha256: 'aa'.repeat(32),
    tunnel_instance_id: input.tunnelInstanceId,
    client_nonce_sha256: 'placeholder',
    mfa_auth_time: Math.floor(input.mfaAuthTime.getTime() / 1000),
    amr: ['pwd', 'totp'],
    policy_generation: input.policyGeneration,
    source_zone: input.sourceZone,
    protected_networks: input.protectedNetworks,
    protected_dns_servers: input.protectedDnsServers,
    ...overrides,
  })
    .setProtectedHeader({ alg: 'EdDSA', kid: signingProfile.keyId, typ: 'st+tunnel-assertion' })
    .setIssuer('secure-transmission-session-broker')
    .setAudience(input.gatewayId)
    .setSubject(input.userId)
    .setJti('44444444-4444-4444-8444-444444444444')
    .setIssuedAt(issuedAtSeconds)
    .setNotBefore(issuedAtSeconds)
    .setExpirationTime(issuedAtSeconds + 120)
    .sign(privateKey);
}

describe('device-bound, short-lived tunnel assertions', () => {
  it('issues and verifies a signed assertion only for the exact gateway/device request', async () => {
    const issued = await issueTunnelAssertion(input, signingProfile, now);
    expect(issued.expiresAt).toBe('2026-07-23T12:02:00.000Z');

    const verified = await verifyTunnelAssertion(issued.token, signingProfile, {
      gatewayId: input.gatewayId,
      deviceId: input.deviceId,
      applicationId: input.applicationId,
      certificateThumbprintSha256: input.certificateThumbprintSha256,
      tunnelInstanceId: input.tunnelInstanceId,
      clientNonce: input.clientNonce,
      ...protectedInfrastructureBinding,
    }, new Date('2026-07-23T12:01:00.000Z'));

    expect(verified).toMatchObject({
      assertionId: issued.assertionId,
      userId: input.userId,
      userAuthEpoch: 7,
      deviceId: input.deviceId,
      applicationId: input.applicationId,
      certificateThumbprintSha256: 'aa'.repeat(32),
      tunnelInstanceId: input.tunnelInstanceId,
      gatewayId: input.gatewayId,
      authenticationMethods: ['pwd', 'totp'],
      policyGeneration: 42,
      sourceZone: 'office_clients',
      protectedNetworks: ['10.80.0.0/24'],
      protectedDnsServers: ['10.80.0.53'],
    });
  });

  it('issues and verifies a SignedEnvelopeV2 tunnel assertion with dual signatures', async () => {
    const issued = await issueTunnelAssertionV2(input, v2IssueProfile(), now);
    expect(isTunnelAssertionV2Token(issued.token)).toBe(true);

    const verified = await verifyTunnelAssertion(issued.token, v2VerifyProfile(41), {
      gatewayId: input.gatewayId,
      deviceId: input.deviceId,
      applicationId: input.applicationId,
      certificateThumbprintSha256: input.certificateThumbprintSha256,
      tunnelInstanceId: input.tunnelInstanceId,
      clientNonce: input.clientNonce,
      ...protectedInfrastructureBinding,
    }, new Date('2026-07-23T12:01:00.000Z'));

    expect(verified).toMatchObject({
      assertionId: issued.assertionId,
      userId: input.userId,
      userAuthEpoch: 7,
      deviceId: input.deviceId,
      applicationId: input.applicationId,
      certificateThumbprintSha256: 'aa'.repeat(32),
      tunnelInstanceId: input.tunnelInstanceId,
      gatewayId: input.gatewayId,
      authenticationMethods: ['pwd', 'totp'],
      policyGeneration: 42,
      sourceZone: 'office_clients',
      protectedNetworks: ['10.80.0.0/24'],
      protectedDnsServers: ['10.80.0.53'],
    });
    const envelope = decodeTunnelAssertionV2Envelope(issued.token);
    expect(envelope.context).toBe('tunnel_assertion');
    expect(envelope.generation).toBe(42);
    expect(envelope.previousGeneration).toBe(41);
    expect(envelope.signatures.map((signature) => signature.algorithm).sort()).toEqual(['Ed25519', 'ML-DSA-65']);
  });

  it('keeps legacy JWT tunnel assertions readable during migration', async () => {
    const issued = await issueTunnelAssertion(input, signingProfile, now);
    const verified = await verifyTunnelAssertion(issued.token, v2VerifyProfile(100), {
      gatewayId: input.gatewayId,
      deviceId: input.deviceId,
      applicationId: input.applicationId,
      certificateThumbprintSha256: input.certificateThumbprintSha256,
      tunnelInstanceId: input.tunnelInstanceId,
      clientNonce: input.clientNonce,
      ...protectedInfrastructureBinding,
    }, new Date('2026-07-23T12:01:00.000Z'));

    expect(verified.assertionId).toBe(issued.assertionId);
    expect(verified.policyGeneration).toBe(42);
  });

  it('rejects SignedEnvelopeV2 tunnel assertions without verifier configuration', async () => {
    const issued = await issueTunnelAssertionV2(input, v2IssueProfile(), now);
    await expect(verifyTunnelAssertion(issued.token, signingProfile, {
      gatewayId: input.gatewayId,
      deviceId: input.deviceId,
      applicationId: input.applicationId,
      certificateThumbprintSha256: input.certificateThumbprintSha256,
      tunnelInstanceId: input.tunnelInstanceId,
      clientNonce: input.clientNonce,
      ...protectedInfrastructureBinding,
    }, new Date('2026-07-23T12:01:00.000Z'))).rejects.toMatchObject({
      code: 'INVALID_TUNNEL_ASSERTION',
      statusCode: 401,
    });
  });

  it('rejects stale, wrong-context, and tampered SignedEnvelopeV2 tunnel assertions', async () => {
    const issued = await issueTunnelAssertionV2(input, v2IssueProfile(), now);

    await expect(verifyTunnelAssertion(issued.token, v2VerifyProfile(42), {
      gatewayId: input.gatewayId,
      deviceId: input.deviceId,
      applicationId: input.applicationId,
      certificateThumbprintSha256: input.certificateThumbprintSha256,
      tunnelInstanceId: input.tunnelInstanceId,
      clientNonce: input.clientNonce,
      ...protectedInfrastructureBinding,
    }, new Date('2026-07-23T12:01:00.000Z'))).rejects.toMatchObject({
      code: 'INVALID_TUNNEL_ASSERTION',
      statusCode: 401,
    });

    const wrongContext = {
      ...decodeTunnelAssertionV2Envelope(issued.token),
      context: 'policy' as const,
    };
    await expect(verifyTunnelAssertion(encodeTunnelAssertionV2Envelope(wrongContext), v2VerifyProfile(), {
      gatewayId: input.gatewayId,
      deviceId: input.deviceId,
      applicationId: input.applicationId,
      certificateThumbprintSha256: input.certificateThumbprintSha256,
      tunnelInstanceId: input.tunnelInstanceId,
      clientNonce: input.clientNonce,
      ...protectedInfrastructureBinding,
    }, new Date('2026-07-23T12:01:00.000Z'))).rejects.toMatchObject({
      code: 'INVALID_TUNNEL_ASSERTION',
      statusCode: 401,
    });

    const tampered = decodeTunnelAssertionV2Envelope(issued.token);
    tampered.payload = {
      ...tampered.payload,
      deviceId: '44444444-4444-4444-8444-444444444444',
    };
    await expect(verifyTunnelAssertion(encodeTunnelAssertionV2Envelope(tampered), v2VerifyProfile(), {
      gatewayId: input.gatewayId,
      deviceId: input.deviceId,
      applicationId: input.applicationId,
      certificateThumbprintSha256: input.certificateThumbprintSha256,
      tunnelInstanceId: input.tunnelInstanceId,
      clientNonce: input.clientNonce,
      ...protectedInfrastructureBinding,
    }, new Date('2026-07-23T12:01:00.000Z'))).rejects.toMatchObject({
      code: 'INVALID_TUNNEL_ASSERTION',
      statusCode: 401,
    });
  });

  it('rejects SignedEnvelopeV2 tunnel assertion replay against another binding', async () => {
    const issued = await issueTunnelAssertionV2(input, v2IssueProfile(), now);
    await expect(verifyTunnelAssertion(issued.token, v2VerifyProfile(), {
      gatewayId: input.gatewayId,
      deviceId: '44444444-4444-4444-8444-444444444444',
      applicationId: input.applicationId,
      certificateThumbprintSha256: input.certificateThumbprintSha256,
      tunnelInstanceId: input.tunnelInstanceId,
      clientNonce: input.clientNonce,
      ...protectedInfrastructureBinding,
    }, new Date('2026-07-23T12:01:00.000Z'))).rejects.toMatchObject({
      code: 'TUNNEL_ASSERTION_BINDING_MISMATCH',
      statusCode: 401,
    });
  });

  it.each([
    ['another gateway', { gatewayId: 'gateway-rack-b-01' }],
    ['another device', { deviceId: '44444444-4444-4444-8444-444444444444' }],
    ['another application', { applicationId: '99999999-9999-4999-8999-999999999999' }],
    ['another certificate', { certificateThumbprintSha256: 'bb'.repeat(32) }],
    ['another tunnel', { tunnelInstanceId: '55555555-5555-4555-8555-555555555555' }],
    ['another nonce', { clientNonce: randomBytes(32).toString('base64url') }],
    ['another protected network', { protectedNetworks: ['10.81.0.0/24'], protectedDnsServers: ['10.81.0.53'] }],
    ['another protected DNS resolver', { protectedDnsServers: ['10.80.0.54'] }],
  ])('rejects replay against %s', async (_name, override) => {
    const issued = await issueTunnelAssertion(input, signingProfile, now);
    await expect(verifyTunnelAssertion(issued.token, signingProfile, {
      gatewayId: input.gatewayId,
      deviceId: input.deviceId,
      applicationId: input.applicationId,
      certificateThumbprintSha256: input.certificateThumbprintSha256,
      tunnelInstanceId: input.tunnelInstanceId,
      clientNonce: input.clientNonce,
      ...protectedInfrastructureBinding,
      ...override,
    }, new Date('2026-07-23T12:01:00.000Z'))).rejects.toMatchObject({
      statusCode: 401,
    });
  });

  it('rejects an expired assertion', async () => {
    const issued = await issueTunnelAssertion(input, signingProfile, now);
    await expect(verifyTunnelAssertion(issued.token, signingProfile, {
      gatewayId: input.gatewayId,
      deviceId: input.deviceId,
      applicationId: input.applicationId,
      certificateThumbprintSha256: input.certificateThumbprintSha256,
      tunnelInstanceId: input.tunnelInstanceId,
      clientNonce: input.clientNonce,
      ...protectedInfrastructureBinding,
    }, new Date('2026-07-23T12:02:06.000Z'))).rejects.toMatchObject({
      code: 'INVALID_TUNNEL_ASSERTION',
      statusCode: 401,
    });
  });

  it('requires a verified TOTP method and refuses overlong assertions', async () => {
    await expect(issueTunnelAssertion({
      ...input,
      authenticationMethods: ['pwd'],
    }, signingProfile, now)).rejects.toEqual(expect.objectContaining<Partial<DomainError>>({
      code: 'MFA_REQUIRED',
      statusCode: 403,
    }));

    await expect(issueTunnelAssertion({
      ...input,
      authenticationMethods: ['pwd', 'totp', 'totp'],
    }, signingProfile, now)).rejects.toEqual(expect.objectContaining<Partial<DomainError>>({
      code: 'INVALID_TUNNEL_ASSERTION_INPUT',
      statusCode: 422,
    }));

    await expect(issueTunnelAssertion({
      ...input,
      lifetimeSeconds: 121,
    }, signingProfile, now)).rejects.toEqual(expect.objectContaining<Partial<DomainError>>({
      code: 'INVALID_TUNNEL_ASSERTION_INPUT',
      statusCode: 422,
    }));
  });

  it.each([
    ['duplicate MFA methods', { amr: ['pwd', 'totp', 'totp'] }],
    ['invalid source zone', { source_zone: 'managed clients' }],
    ['future MFA authentication time', { mfa_auth_time: Math.floor(now.getTime() / 1000) + 30 }],
  ])('rejects a validly signed assertion with %s', async (_name, overrides) => {
    const token = await signedAssertionWithClaims({
      client_nonce_sha256: tunnelClientNonceDigest(input.clientNonce),
      ...overrides,
    });
    await expect(verifyTunnelAssertion(token, signingProfile, {
      gatewayId: input.gatewayId,
      deviceId: input.deviceId,
      applicationId: input.applicationId,
      certificateThumbprintSha256: input.certificateThumbprintSha256,
      tunnelInstanceId: input.tunnelInstanceId,
      clientNonce: input.clientNonce,
      ...protectedInfrastructureBinding,
    }, now)).rejects.toEqual(expect.objectContaining<Partial<DomainError>>({
      code: 'INVALID_TUNNEL_ASSERTION',
      statusCode: 401,
    }));
  });

  it('detects token tampering', async () => {
    const issued = await issueTunnelAssertion(input, signingProfile, now);
    const [header, payload, signature] = issued.token.split('.');
    const tampered = `${header}.${payload?.slice(0, -1)}A.${signature}`;
    await expect(verifyTunnelAssertion(tampered, signingProfile, {
      gatewayId: input.gatewayId,
      deviceId: input.deviceId,
      applicationId: input.applicationId,
      certificateThumbprintSha256: input.certificateThumbprintSha256,
      tunnelInstanceId: input.tunnelInstanceId,
      clientNonce: input.clientNonce,
      ...protectedInfrastructureBinding,
    }, now)).rejects.toMatchObject({
      code: 'INVALID_TUNNEL_ASSERTION',
      statusCode: 401,
    });
  });
});
