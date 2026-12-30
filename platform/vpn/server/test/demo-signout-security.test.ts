import cookie from '@fastify/cookie';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import { hashOpaqueToken } from '../src/auth/crypto.js';
import type { AppConfig } from '../src/config.js';
import { parseIpv4Cidr } from '../src/domain/ipv4-cidr.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerDemoOnboardingRoutes } from '../src/routes/demo-onboarding.js';
import type { ControlPlaneStore } from '../src/store/types.js';
import type { DemoOidcAccessToken, Device, DeviceTunnelCredential } from '../src/types.js';

const sessionSecret = 'demo-signout-session-secret-at-least-32-bytes';
const accessToken = 'a'.repeat(64);
const deviceId = '11111111-1111-4111-8111-111111111111';
const otherDeviceId = '22222222-2222-4222-8222-222222222222';
const clientSessionId = '33333333-3333-4333-8333-333333333333';
const providerSessionId = '44444444-4444-4444-8444-444444444444';
const identityId = '55555555-5555-4555-8555-555555555555';
const certificatePem = readFileSync(
  join(process.cwd(), 'test', 'fixtures', 'proxy-client-cert.crt'),
  'utf8',
);
const certificateThumbprint = new X509Certificate(certificatePem)
  .fingerprint256
  .replaceAll(':', '')
  .toLowerCase();
const certificateHeaders = {
  'x-st-client-cert-verified': 'SUCCESS',
  'x-st-client-cert': encodeURIComponent(certificatePem),
  authorization: `Bearer ${accessToken}`,
};

function activeDevice(): Device {
  const now = Date.now();
  return {
    id: deviceId,
    external_id: 'lan-demo-device',
    hostname: 'lan-demo-device',
    serial_number: null,
    owner_identity_id: null,
    device_group: 'demo-onboarding',
    certificate_serial: 'aabbccddeeff',
    certificate_status: 'valid',
    certificate_not_before: new Date(now - 60_000).toISOString(),
    certificate_not_after: new Date(now + 86_400_000).toISOString(),
    certificate_revoked_at: null,
    posture_state: 'compliant',
    status: 'active',
    attributes: { onboarding_workflow: 'lan-demo' },
    last_seen_at: null,
    version: 1,
    created_at: new Date(now).toISOString(),
    updated_at: new Date(now).toISOString(),
  };
}

async function fixture(tokenDeviceId = deviceId, clientSession: string | null = clientSessionId) {
  const app = Fastify({ logger: false });
  await app.register(cookie);
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DomainError) {
      return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
    }
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR', message: String(error) } });
  });

  const now = Date.now();
  const credential: DeviceTunnelCredential = {
    device_id: deviceId,
    certificate_thumbprint_sha256: certificateThumbprint,
    public_key_spki_sha256: null,
    status: 'active',
    not_before: new Date(now - 60_000).toISOString(),
    not_after: new Date(now + 86_400_000).toISOString(),
    revoked_at: null,
    version: 1,
    created_at: new Date(now).toISOString(),
    updated_at: new Date(now).toISOString(),
  };
  const token: DemoOidcAccessToken = {
    provider_session_id: providerSessionId,
    client_session_id: clientSession,
    identity_id: identityId,
    device_id: tokenDeviceId,
    client_id: 'secure-transmission-windows',
    expires_at: new Date(now + 600_000).toISOString(),
    revoked_at: null,
    created_at: new Date(now).toISOString(),
  };
  const revokedSessions: string[] = [];
  const revokedTokens: string[] = [];
  const store = {
    findDeviceTunnelCredentialByThumbprint: async (value: string) => (
      value === certificateThumbprint ? credential : null
    ),
    getDevice: async (value: string) => (value === deviceId ? activeDevice() : null),
    findDemoOidcAccessTokenByHash: async (value: string) => (
      value === hashOpaqueToken(accessToken, sessionSecret) ? token : null
    ),
    revokeSession: async (value: string) => { revokedSessions.push(value); return true; },
    revokeDemoOidcAccessToken: async (value: string) => { revokedTokens.push(value); return true; },
  } as unknown as ControlPlaneStore;
  const audit = {
    mutateForPrincipal: async <T>(
      _principal: unknown,
      _input: unknown,
      operation: (transaction: ControlPlaneStore) => Promise<T>,
    ) => operation(store),
  } as unknown as AuditService;
  const guard = { authenticate: async () => undefined } as unknown as AuthGuard;
  const config = {
    env: 'test',
    demoBootstrapEnabled: true,
    demoLanCidr: parseIpv4Cidr('192.168.50.0/24'),
    sessionSecret,
    cookieSecure: false,
    tunnelBroker: {
      trustMtlsProxyHeaders: true,
      mtlsProxyCidrs: ['127.0.0.1/32'],
      sourceZone: 'demo-tunnel',
    },
  } as unknown as AppConfig;

  await registerDemoOnboardingRoutes(app, { config, store, audit, guard });
  return { app, revokedSessions, revokedTokens };
}

describe('device-bound client signout', () => {
  it('requires an enrolled-device certificate before inspecting the bearer token', async () => {
    const value = await fixture();
    const response = await value.app.inject({
      method: 'POST',
      url: '/client/session/signout',
      headers: { authorization: `Bearer ${accessToken}` },
    });
    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_REQUIRED');
    expect(value.revokedSessions).toEqual([]);
    await value.app.close();
  });

  it('rejects a bearer session issued to another enrolled device', async () => {
    const value = await fixture(otherDeviceId);
    const response = await value.app.inject({
      method: 'POST',
      url: '/client/session/signout',
      headers: certificateHeaders,
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('CLIENT_SESSION_DEVICE_MISMATCH');
    expect(value.revokedSessions).toEqual([]);
    await value.app.close();
  });

  it('revokes both authentication sessions only for the certificate-bound token', async () => {
    const value = await fixture();
    const response = await value.app.inject({
      method: 'POST',
      url: '/client/session/signout',
      headers: certificateHeaders,
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({ signed_out: true, portal_uri: '/access/?prompt=login' });
    expect(value.revokedSessions).toEqual([clientSessionId, providerSessionId]);
    expect(value.revokedTokens).toEqual([hashOpaqueToken(accessToken, sessionSecret)]);
    await value.app.close();
  });

  it('revokes the provider session when signout happens before the first broker exchange', async () => {
    const value = await fixture(deviceId, null);
    const response = await value.app.inject({
      method: 'POST',
      url: '/client/session/signout',
      headers: certificateHeaders,
    });
    expect(response.statusCode).toBe(200);
    expect(value.revokedSessions).toEqual([providerSessionId]);
    expect(value.revokedTokens).toEqual([hashOpaqueToken(accessToken, sessionSecret)]);
    await value.app.close();
  });
});
