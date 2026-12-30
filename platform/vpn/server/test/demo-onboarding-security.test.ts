import cookie from '@fastify/cookie';
import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import { hashOpaqueToken } from '../src/auth/crypto.js';
import { encryptMfaSecret, generateTotpSecret, totpCode } from '../src/auth/mfa.js';
import type { AppConfig } from '../src/config.js';
import { parseIpv4Cidr } from '../src/domain/ipv4-cidr.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import {
  LAN_DEMO_APPLICATION_TOPOLOGY,
  registerDemoOnboardingRoutes,
  requireConfiguredDemoApplicationTuple,
} from '../src/routes/demo-onboarding.js';
import type {
  ControlPlaneStore,
  RedeemDemoClientCommissioningInput,
  RedeemDemoDeviceActivationCodeInput,
} from '../src/store/types.js';
import type {
  DemoDeviceActivationCode,
  DemoOnboardingSession,
  DemoPortalLaunchToken,
  Device,
  IdentityWithCredential,
} from '../src/types.js';

const sessionSecret = 'demo-onboarding-session-secret-at-least-32-bytes';
const fieldEncryptionKey = 'demo-onboarding-field-key-at-least-32-bytes';
const activationCode = `st_activate_${'a'.repeat(43)}`;
const onboardingCookie = `st_onboarding_${'b'.repeat(43)}`;
const portalLaunchToken = `st_portal_${'c'.repeat(43)}`;
const deviceId = '11111111-1111-4111-8111-111111111111';
const identityId = '22222222-2222-4222-8222-222222222222';

const device: Device = {
  id: deviceId,
  external_id: 'lan-aabbccddeeff',
  hostname: 'demo-device',
  serial_number: null,
  owner_identity_id: null,
  device_group: 'demo-onboarding',
  certificate_serial: 'aabbccddeeff',
  certificate_status: 'valid',
  certificate_not_before: new Date(Date.now() - 60_000).toISOString(),
  certificate_not_after: new Date(Date.now() + 86_400_000).toISOString(),
  certificate_revoked_at: null,
  posture_state: 'compliant',
  status: 'active',
  attributes: { ipv4_address: '192.168.50.20', mac_address: 'aa:bb:cc:dd:ee:ff' },
  last_seen_at: null,
  version: 1,
  created_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
};

function identity(): IdentityWithCredential {
  return {
    id: identityId,
    username: 'demo.user',
    display_name: 'Demo User',
    kind: 'user',
    status: 'active',
    groups: [],
    roles: [],
    attributes: {},
    password_hash: null,
    locked_until: null,
    auth_epoch: 1,
    version: 1,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
}

function config(demoSharedNatSourceIp?: string): AppConfig {
  return {
    env: 'test',
    host: '127.0.0.1',
    port: 3000,
    logLevel: 'silent',
    demoBootstrapEnabled: true,
    demoLanCidr: parseIpv4Cidr('192.168.50.0/24'),
    ...(demoSharedNatSourceIp ? { demoSharedNatSourceIp } : {}),
    trustProxy: false,
    cookieSecure: false,
    sessionTtlSeconds: 600,
    sessionSecret,
    fieldEncryptionKey,
    migrationsDir: '',
    publicBaseUrl: new URL('http://localhost:3000'),
    policySigning: null,
    releaseArtifactSigning: { format: 'legacy' },
    deviceCertificateBootstrapAuthorization: {
      hmacSecret: 'demo-client-commissioning-hmac-secret-at-least-32-bytes',
      maximumLifetimeSeconds: 86_400,
    },
    database: { max: 1, ssl: false, connectionString: 'postgres://unused' },
  };
}

interface FixtureOptions {
  activationExpiresAt?: string;
  activationSourceIp?: string;
  duplicateUsername?: boolean;
  onboardingState?: DemoOnboardingSession['state'];
  confirmMfa?: boolean;
  sharedNatSourceIp?: string;
  onboardingSourceIp?: string;
}

async function fixture(options: FixtureOptions = {}) {
  const app = Fastify({ logger: false });
  await app.register(cookie);
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DomainError) {
      return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
    }
    if ((error as { code?: string }).code === '23505') {
      return reply.code(409).send({ error: { code: 'CONFLICT', message: 'A resource with that unique value already exists' } });
    }
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR', message: 'Internal server error' } });
  });

  const activation: DemoDeviceActivationCode = {
    id: '33333333-3333-4333-8333-333333333333',
    device_id: deviceId,
    approved_source_ip: options.activationSourceIp ?? '192.168.50.20',
    expires_at: options.activationExpiresAt ?? new Date(Date.now() + 60_000).toISOString(),
    redeemed_at: options.onboardingState && options.onboardingState !== 'activated'
      ? new Date().toISOString()
      : null,
    client_commissioning_redeemed_at: null,
    revoked_at: null,
    created_by: '44444444-4444-4444-8444-444444444444',
    created_at: new Date().toISOString(),
  };
  const onboarding: DemoOnboardingSession = {
    id: '55555555-5555-4555-8555-555555555555',
    activation_code_id: activation.id,
    device_id: deviceId,
    identity_id: options.onboardingState === 'activated' ? null : identityId,
    source_ip: options.onboardingSourceIp ?? '192.168.50.20',
    state: options.onboardingState ?? 'activated',
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
  const secret = generateTotpSecret();
  let portalHash = hashOpaqueToken(portalLaunchToken, sessionSecret);
  let portalRedeemed = false;
  const auditEvents: unknown[] = [];

  const store = {
    redeemDemoDeviceActivationCode: async (input: RedeemDemoDeviceActivationCodeInput) => {
      if (
        activation.redeemed_at
        || activation.revoked_at
        || Date.parse(activation.expires_at) <= Date.now()
        || (!input.trusted_nat_source && activation.approved_source_ip !== input.source_ip)
        || input.activation_token_hash !== hashOpaqueToken(activationCode, sessionSecret)
      ) return null;
      activation.redeemed_at = new Date().toISOString();
      return { ...onboarding, source_ip: input.source_ip };
    },
    redeemDemoClientCommissioning: async (input: RedeemDemoClientCommissioningInput) => {
      if (
        !activation.redeemed_at
        || activation.client_commissioning_redeemed_at
        || activation.revoked_at
        || Date.parse(activation.expires_at) <= Date.now()
        || (!input.trusted_nat_source && activation.approved_source_ip !== input.source_ip)
        || onboarding.source_ip !== input.source_ip
        || onboarding.state !== 'authenticated'
        || !onboarding.identity_id
        || input.activation_token_hash !== hashOpaqueToken(activationCode, sessionSecret)
      ) return null;
      activation.client_commissioning_redeemed_at = new Date().toISOString();
      onboarding.state = 'completed';
      return { ...onboarding };
    },
    findDemoOnboardingSessionByTokenHash: async () => onboarding,
    createIdentity: async () => {
      if (options.duplicateUsername) throw Object.assign(new Error('duplicate username'), { code: '23505' });
      return identity();
    },
    upsertIdentityMfa: async () => ({
      identity_id: identityId,
      encrypted_secret: encryptMfaSecret(secret, fieldEncryptionKey),
      confirmed_at: null,
      last_used_step: null,
    }),
    updateDemoOnboardingSession: async () => onboarding,
    findIdentityCredentialById: async () => identity(),
    getIdentityMfa: async () => ({
      identity_id: identityId,
      encrypted_secret: encryptMfaSecret(secret, fieldEncryptionKey),
      confirmed_at: null,
      last_used_step: null,
    }),
    confirmIdentityMfa: async () => options.confirmMfa !== false,
    createSession: async () => null,
    consumeDemoPortalLaunchToken: async (inputHash: string, portalSessionHash: string) => {
      if (portalRedeemed || inputHash !== portalHash) return null;
      portalRedeemed = true;
      portalHash = portalSessionHash;
      return {
        id: '66666666-6666-4666-8666-666666666666',
        device_id: deviceId,
        return_uri: '/access/?prompt=login',
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        redeemed_at: new Date().toISOString(),
        created_at: new Date().toISOString(),
      } satisfies DemoPortalLaunchToken;
    },
  } as unknown as ControlPlaneStore;

  const audit = {
    mutate: async <T>(_input: unknown, operation: (transaction: ControlPlaneStore) => Promise<T>) => operation(store),
    mutateForPrincipal: async <T>(_principal: unknown, _input: unknown, operation: (transaction: ControlPlaneStore) => Promise<T>) => operation(store),
    snapshotForPrincipal: async <T>(_principal: unknown, _input: unknown, operation: (transaction: ControlPlaneStore) => Promise<T>) => operation(store),
    record: async (input: unknown) => { auditEvents.push(input); },
    recordForPrincipal: async (input: unknown) => { auditEvents.push(input); },
  } as unknown as AuditService;
  const guard = {
    authenticate: async () => { throw new DomainError('UNAUTHENTICATED', 'Authentication required', 401); },
  } as unknown as AuthGuard;
  await registerDemoOnboardingRoutes(app, { config: config(options.sharedNatSourceIp), store, audit, guard });
  return { app, activation, onboarding, secret, auditEvents, portalHash: () => portalHash };
}

describe('demo onboarding trust boundaries', () => {
  it('publishes only the application tuple backed by the commissioned single-PC topology', () => {
    expect(() => requireConfiguredDemoApplicationTuple({
      tunnel_visible_ip: LAN_DEMO_APPLICATION_TOPOLOGY.tunnelVisibleIp,
      port: LAN_DEMO_APPLICATION_TOPOLOGY.listenerPort,
      backend_ip: LAN_DEMO_APPLICATION_TOPOLOGY.backendIp,
      backend_port: LAN_DEMO_APPLICATION_TOPOLOGY.backendPort,
    })).not.toThrow();
    expect(() => requireConfiguredDemoApplicationTuple({
      tunnel_visible_ip: '10.80.0.99',
      port: LAN_DEMO_APPLICATION_TOPOLOGY.listenerPort,
      backend_ip: LAN_DEMO_APPLICATION_TOPOLOGY.backendIp,
      backend_port: LAN_DEMO_APPLICATION_TOPOLOGY.backendPort,
    })).toThrowError(expect.objectContaining({ code: 'DEMO_APPLICATION_TOPOLOGY_MISMATCH' }));
  });

  it('binds activation to the approved source and rejects replay', async () => {
    const value = await fixture();
    const wrongSource = await value.app.inject({
      method: 'POST',
      url: '/access/activate',
      remoteAddress: '192.168.50.21',
      payload: { activation_code: activationCode },
    });
    expect(wrongSource.statusCode).toBe(403);
    expect(wrongSource.json().error.code).toBe('ACTIVATION_REJECTED');

    const accepted = await value.app.inject({
      method: 'POST',
      url: '/access/activate',
      remoteAddress: '192.168.50.20',
      payload: { activation_code: activationCode },
    });
    expect(accepted.statusCode).toBe(200);
    expect(accepted.headers['set-cookie']).toContain('Path=/api/v1');

    const replay = await value.app.inject({
      method: 'POST',
      url: '/access/activate',
      remoteAddress: '192.168.50.20',
      payload: { activation_code: activationCode },
    });
    expect(replay.statusCode).toBe(403);
    expect(replay.json().error.code).toBe('ACTIVATION_REJECTED');
    await value.app.close();
  });

  it('rejects expired activation and sources outside the configured LAN', async () => {
    const expired = await fixture({ activationExpiresAt: new Date(Date.now() - 1).toISOString() });
    const expiredResponse = await expired.app.inject({
      method: 'POST', url: '/access/activate', remoteAddress: '192.168.50.20', payload: { activation_code: activationCode },
    });
    expect(expiredResponse.statusCode).toBe(403);
    expect(expiredResponse.json().error.code).toBe('ACTIVATION_REJECTED');
    await expired.app.close();

    const outside = await fixture();
    const outsideResponse = await outside.app.inject({
      method: 'POST', url: '/access/activate', remoteAddress: '192.168.51.20', payload: { activation_code: activationCode },
    });
    expect(outsideResponse.statusCode).toBe(403);
    expect(outsideResponse.json().error.code).toBe('DEMO_SOURCE_REJECTED');
    await outside.app.close();
  });

  it('accepts only the explicitly configured shared-NAT source and retains one-time redemption', async () => {
    const value = await fixture({ sharedNatSourceIp: '10.83.0.1' });
    const accepted = await value.app.inject({
      method: 'POST',
      url: '/access/activate',
      remoteAddress: '10.83.0.1',
      payload: { activation_code: activationCode },
    });
    expect(accepted.statusCode).toBe(200);
    expect(accepted.headers['set-cookie']).toContain('Path=/api/v1');

    const replay = await value.app.inject({
      method: 'POST',
      url: '/access/activate',
      remoteAddress: '10.83.0.1',
      payload: { activation_code: activationCode },
    });
    expect(replay.statusCode).toBe(403);
    expect(replay.json().error.code).toBe('ACTIVATION_REJECTED');
    await value.app.close();

    const unconfigured = await fixture();
    const rejected = await unconfigured.app.inject({
      method: 'POST',
      url: '/access/activate',
      remoteAddress: '10.83.0.1',
      payload: { activation_code: activationCode },
    });
    expect(rejected.statusCode).toBe(403);
    expect(rejected.json().error.code).toBe('DEMO_SOURCE_REJECTED');
    await unconfigured.app.close();
  });

  it('exchanges the same activation code once for a short-lived client commissioning authorization after MFA', async () => {
    const pending = await fixture({ onboardingState: 'signup_mfa_pending' });
    const beforeMfa = await pending.app.inject({
      method: 'POST',
      url: '/access/client-commissioning',
      remoteAddress: '192.168.50.20',
      payload: { activation_code: activationCode },
    });
    expect(beforeMfa.statusCode).toBe(403);
    expect(beforeMfa.json().error.code).toBe('CLIENT_COMMISSIONING_REJECTED');
    await pending.app.close();

    const value = await fixture({ onboardingState: 'authenticated' });
    const accepted = await value.app.inject({
      method: 'POST',
      url: '/access/client-commissioning',
      remoteAddress: '192.168.50.20',
      payload: { activation_code: activationCode },
    });
    expect(accepted.statusCode).toBe(200);
    expect(accepted.headers['cache-control']).toContain('no-store');
    expect(accepted.json()).toMatchObject({
      kind: 'secure-transmission.windows-client.one-time-commissioning.v1',
    });
    expect(accepted.json().commissioning_authorization).toMatch(
      new RegExp(`^stb1\\.${deviceId.replaceAll('-', '\\-')}\\.`),
    );
    expect(value.onboarding.state).toBe('completed');

    const replay = await value.app.inject({
      method: 'POST',
      url: '/access/client-commissioning',
      remoteAddress: '192.168.50.20',
      payload: { activation_code: activationCode },
    });
    expect(replay.statusCode).toBe(403);
    expect(replay.json().error.code).toBe('CLIENT_COMMISSIONING_REJECTED');
    expect(JSON.stringify(value.auditEvents)).not.toContain('stb1.');
    await value.app.close();
  });

  it('allows client commissioning only through the configured shared-NAT boundary', async () => {
    const value = await fixture({
      onboardingState: 'authenticated',
      sharedNatSourceIp: '10.83.0.1',
      onboardingSourceIp: '10.83.0.1',
    });
    const accepted = await value.app.inject({
      method: 'POST',
      url: '/access/client-commissioning',
      remoteAddress: '10.83.0.1',
      payload: { activation_code: activationCode },
    });
    expect(accepted.statusCode).toBe(200);
    expect(accepted.json().kind).toBe('secure-transmission.windows-client.one-time-commissioning.v1');
    await value.app.close();
  });

  it('returns a conflict for duplicate signup usernames without advancing onboarding', async () => {
    const value = await fixture({ duplicateUsername: true, onboardingState: 'activated' });
    const response = await value.app.inject({
      method: 'POST',
      url: '/access/signup',
      remoteAddress: '192.168.50.20',
      headers: { cookie: `${'st_onboarding'}=${onboardingCookie}` },
      payload: { username: 'demo.user', display_name: 'Duplicate User', password: 'a sufficiently long passphrase' },
    });
    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('CONFLICT');
    expect(value.onboarding.state).toBe('activated');
    await value.app.close();
  });

  it('rejects invalid and replayed TOTP confirmation', async () => {
    const invalid = await fixture({ onboardingState: 'signup_mfa_pending' });
    const current = totpCode(invalid.secret);
    const wrong = current === '000000' ? '111111' : '000000';
    const invalidResponse = await invalid.app.inject({
      method: 'POST', url: '/access/totp/confirm', remoteAddress: '192.168.50.20',
      headers: { cookie: `st_onboarding=${onboardingCookie}` }, payload: { mfa_code: wrong },
    });
    expect(invalidResponse.statusCode).toBe(401);
    expect(invalidResponse.json().error.code).toBe('MFA_REQUIRED');
    await invalid.app.close();

    const replayed = await fixture({ onboardingState: 'signup_mfa_pending', confirmMfa: false });
    const replayResponse = await replayed.app.inject({
      method: 'POST', url: '/access/totp/confirm', remoteAddress: '192.168.50.20',
      headers: { cookie: `st_onboarding=${onboardingCookie}` }, payload: { mfa_code: totpCode(replayed.secret) },
    });
    expect(replayResponse.statusCode).toBe(401);
    expect(replayResponse.json().error.code).toBe('MFA_REPLAYED');
    await replayed.app.close();
  });

  it('rotates a one-time portal launch into a separate device-session cookie', async () => {
    const value = await fixture();
    const originalHash = value.portalHash();
    const accepted = await value.app.inject({
      method: 'POST', url: '/access/portal-launch', payload: { portal_launch_token: portalLaunchToken },
    });
    expect(accepted.statusCode).toBe(200);
    expect(accepted.headers['set-cookie']).toContain('Path=/api/v1');
    expect(accepted.headers['set-cookie']).not.toContain(portalLaunchToken);
    expect(value.portalHash()).not.toBe(originalHash);

    const replay = await value.app.inject({
      method: 'POST', url: '/access/portal-launch', payload: { portal_launch_token: portalLaunchToken },
    });
    expect(replay.statusCode).toBe(403);
    expect(replay.json().error.code).toBe('PORTAL_LAUNCH_REJECTED');
    await value.app.close();
  });
});
