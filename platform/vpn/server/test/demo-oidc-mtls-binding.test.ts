import cookie from '@fastify/cookie';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import Fastify from 'fastify';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import type { AppConfig } from '../src/config.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerAuthRoutes } from '../src/routes/auth.js';
import type { ControlPlaneStore, CreateSessionInput } from '../src/store/types.js';
import type { AuthSession, Device, DeviceTunnelCredential, IdentityWithCredential } from '../src/types.js';

const issuer = 'https://demo-issuer.example.test/api/v1/oidc';
const identityId = '11111111-1111-4111-8111-111111111111';
const deviceId = '22222222-2222-4222-8222-222222222222';
const otherDeviceId = '33333333-3333-4333-8333-333333333333';
const sessionSecret = 'demo-oidc-mtls-binding-secret-at-least-32-bytes';
const certificatePem = readFileSync(join(process.cwd(), 'test', 'fixtures', 'proxy-client-cert.crt'), 'utf8');
const certificateThumbprint = new X509Certificate(certificatePem).fingerprint256.replaceAll(':', '').toLowerCase();
const certificateHeaders = {
  'x-st-client-cert-verified': 'SUCCESS',
  'x-st-client-cert': encodeURIComponent(certificatePem),
};

async function fixture() {
  const { privateKey, publicKey } = await generateKeyPair('RS256');
  const publicJwk = await exportJWK(publicKey);
  const now = Date.now();
  const identity: IdentityWithCredential = {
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
    created_at: new Date(now).toISOString(),
    updated_at: new Date(now).toISOString(),
  };
  const device: Device = {
    id: deviceId,
    external_id: 'demo-device',
    hostname: 'demo-device',
    serial_number: null,
    owner_identity_id: null,
    device_group: 'demo-onboarding',
    certificate_serial: 'aabbccdd',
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
  let createdSession: AuthSession | null = null;
  const store = {
    findIdentityCredentialById: async (value: string) => value === identityId ? identity : null,
    findDeviceTunnelCredentialByThumbprint: async (value: string) => value === certificateThumbprint ? credential : null,
    getDevice: async (value: string) => value === deviceId ? device : null,
    createSession: async (input: CreateSessionInput) => {
      createdSession = {
        id: '44444444-4444-4444-8444-444444444444',
        identity_id: input.identity_id,
        auth_epoch: input.auth_epoch,
        roles: input.roles,
        authentication_methods: input.authentication_methods,
        authenticated_at: input.authenticated_at,
        mfa_authenticated_at: input.mfa_authenticated_at,
        admin_device_id: input.admin_device_id ?? null,
        expires_at: input.expires_at,
        revoked_at: null,
      };
      return createdSession;
    },
    bindDemoOidcAccessToken: async () => true,
  } as unknown as ControlPlaneStore;
  const audit = {
    mutateForPrincipal: async <T>(
      _principal: unknown,
      _input: unknown,
      operation: (transaction: ControlPlaneStore) => Promise<T>,
    ) => operation(store),
  } as unknown as AuditService;
  const config = {
    env: 'test',
    host: '127.0.0.1',
    port: 3000,
    logLevel: 'silent',
    trustProxy: false,
    cookieSecure: false,
    sessionTtlSeconds: 600,
    sessionSecret,
    fieldEncryptionKey: 'demo-oidc-mtls-field-key-at-least-32-bytes',
    migrationsDir: '',
    publicBaseUrl: new URL('https://demo-issuer.example.test'),
    policySigning: null,
    releaseArtifactSigning: { format: 'legacy' },
    database: { max: 1, ssl: false, connectionString: 'postgres://unused' },
    demoOidcProvider: {
      issuer,
      clientId: 'secure-transmission-windows',
      accessTokenAudience: 'secure-transmission-tunnel-broker',
      redirectUris: ['http://127.0.0.1:48731/callback'],
      signing: { privateKeyPem: 'unused', publicKeyPem: 'unused', keyId: 'unused' },
    },
    oidcSessionBridge: {
      issuer,
      idTokenAudience: 'secure-transmission-windows',
      accessTokenAudience: 'secure-transmission-tunnel-broker',
      jwks: { keys: [{ ...publicJwk, kid: 'test-key', alg: 'RS256', use: 'sig' }] },
      mfaMethods: ['totp'],
      securityEpochClaim: 'auth_epoch',
      maxMfaAgeSeconds: 600,
      clockToleranceSeconds: 30,
      adminDeviceBinding: { requiredForAdminSessions: false, claimName: 'st_admin_device_id', allowedDeviceIds: [] },
    },
    tunnelBroker: {
      trustMtlsProxyHeaders: true,
      mtlsProxyCidrs: ['127.0.0.1/32'],
    },
  } as unknown as AppConfig;
  const app = Fastify({ logger: false });
  await app.register(cookie);
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DomainError) {
      return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
    }
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR', message: String(error) } });
  });
  await registerAuthRoutes(app, {
    config,
    store,
    audit,
    guard: {
      authenticate: async () => undefined,
      require: () => async () => undefined,
    } as unknown as AuthGuard,
  });

  async function tokens(boundDeviceId: string) {
    const issuedAt = Math.floor(Date.now() / 1_000);
    const claims = { amr: ['pwd', 'totp'], auth_time: issuedAt, auth_epoch: 1, st_device_id: boundDeviceId };
    const sign = (audience: string) => new SignJWT(claims)
      .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
      .setIssuer(issuer)
      .setSubject(identityId)
      .setAudience(audience)
      .setIssuedAt(issuedAt)
      .setExpirationTime(issuedAt + 300)
      .sign(privateKey);
    return {
      id_token: await sign('secure-transmission-windows'),
      access_token: await sign('secure-transmission-tunnel-broker'),
    };
  }

  return { app, tokens, createdSession: () => createdSession };
}

describe('demo OIDC session device-certificate binding', () => {
  it('rejects a demo token pair when no enrolled-device certificate is present', async () => {
    const value = await fixture();
    const response = await value.app.inject({
      method: 'POST',
      url: '/auth/oidc/session',
      payload: await value.tokens(deviceId),
    });
    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_REQUIRED');
    expect(value.createdSession()).toBeNull();
    await value.app.close();
  });

  it('rejects a token pair bound to a different device than the certificate', async () => {
    const value = await fixture();
    const response = await value.app.inject({
      method: 'POST',
      url: '/auth/oidc/session',
      headers: certificateHeaders,
      payload: await value.tokens(otherDeviceId),
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('OIDC_DEVICE_CERTIFICATE_MISMATCH');
    expect(value.createdSession()).toBeNull();
    await value.app.close();
  });

  it('creates a session only when the token pair and certificate identify the same device', async () => {
    const value = await fixture();
    const response = await value.app.inject({
      method: 'POST',
      url: '/auth/oidc/session',
      headers: certificateHeaders,
      payload: await value.tokens(deviceId),
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({ admin_device_id: deviceId });
    expect(value.createdSession()?.admin_device_id).toBe(deviceId);
    await value.app.close();
  });
});
