import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { AuditService } from '../src/audit/service.js';
import { hashOpaqueToken, hashPassword } from '../src/auth/crypto.js';
import { buildApp } from '../src/app.js';
import type { AppConfig } from '../src/config.js';
import type { ControlPlaneStore, CreateSessionInput } from '../src/store/types.js';
import type { AuditInput, AuthSession, IdentityWithCredential } from '../src/types.js';

const sessionSecret = 'session-secret-with-at-least-32-bytes';
const fieldEncryptionKey = 'field-key-with-at-least-thirty-two-bytes';
const identityId = '11111111-1111-4111-8111-111111111111';

async function dependencies(options: {
  roles: string[];
  requireAdminDevice: boolean;
}) {
  const identity: IdentityWithCredential = {
    id: identityId,
    username: 'admin.user',
    display_name: 'Admin User',
    kind: 'user',
    status: 'active',
    groups: [],
    roles: options.roles,
    attributes: {},
    version: 1,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    password_hash: await hashPassword('correct horse battery staple'),
    locked_until: null,
    auth_epoch: 3,
  };
  let createSessionCalls = 0;
  const auditEvents: AuditInput[] = [];
  const store = {
    close: async () => undefined,
    ping: async () => true,
    getAppliedMigrations: async () => ({}),
    findIdentityByUsername: async (username: string) => (username === identity.username ? identity : null),
    getIdentityMfa: async () => null,
    clearLoginFailures: async () => true,
    createSession: async (input: CreateSessionInput): Promise<AuthSession | null> => {
      createSessionCalls += 1;
      return {
        id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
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
    },
    findSessionByTokenHash: async (tokenHash: string) => (
      tokenHash === hashOpaqueToken('st_session_' + 'x'.repeat(43), sessionSecret)
        ? null
        : null
    ),
    appendAudit: async (input: AuditInput) => {
      auditEvents.push(input);
      return null as never;
    },
    auditedMutation: async (
      input: AuditInput,
      _key: string,
      operation: (transaction: ControlPlaneStore) => Promise<unknown>,
    ) => {
      auditEvents.push(input);
      return operation(store as unknown as ControlPlaneStore);
    },
  } as unknown as ControlPlaneStore;
  const config: AppConfig = {
    env: 'test',
    host: '127.0.0.1',
    port: 3000,
    logLevel: 'silent',
    trustProxy: false,
    cookieSecure: false,
    sessionTtlSeconds: 3600,
    sessionSecret,
    fieldEncryptionKey,
    migrationsDir: join(process.cwd(), process.cwd().endsWith('server') ? 'migrations' : 'server/migrations'),
    publicBaseUrl: new URL('http://localhost:3000'),
    policySigning: null,
    releaseArtifactSigning: { format: 'legacy' },
    oidcSessionBridge: {
      issuer: 'https://idp.example.test/',
      idTokenAudience: 'secure-transmission-client',
      accessTokenAudience: 'secure-transmission-api',
      jwks: {
        keys: [{
          kty: 'OKP',
          crv: 'Ed25519',
          kid: 'oidc-session-test',
          x: '11qYAYdk4nLEWL45rJWJwcSIBGZkx3E8ByQMy-pgVIs',
        }],
      },
      mfaMethods: ['otp', 'totp', 'webauthn', 'smartcard'],
      securityEpochClaim: 'auth_epoch',
      maxMfaAgeSeconds: 28_800,
      clockToleranceSeconds: 60,
      adminDeviceBinding: {
        requiredForAdminSessions: options.requireAdminDevice,
        claimName: 'st_admin_device_id',
        allowedDeviceIds: ['admin-laptop-01'],
      },
    },
    database: { max: 1, ssl: false, connectionString: 'postgres://unused' },
  };
  return {
    config,
    store,
    audit: new AuditService(store, fieldEncryptionKey),
    createSessionCalls: () => createSessionCalls,
    auditEvents: () => auditEvents,
  };
}

describe('password login admin-device production boundary', () => {
  it('rejects local password admin login before creating a session when admin-device binding is required', async () => {
    const deps = await dependencies({ roles: ['admin'], requireAdminDevice: true });
    const app = await buildApp(deps);
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        username: 'admin.user',
        password: 'correct horse battery staple',
      },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('ADMIN_DEVICE_SESSION_REQUIRED');
    expect(deps.createSessionCalls()).toBe(0);
    expect(deps.auditEvents()).toEqual([
      expect.objectContaining({
        actor_type: 'identity',
        actor_id: identityId,
        action: 'auth.login',
        result: 'denied',
        details: { reason: 'admin_device_binding_required' },
      }),
    ]);
    await app.close();
  });

  it('rejects delegated local password administrator login when admin-device binding is required', async () => {
    const deps = await dependencies({ roles: ['security_admin'], requireAdminDevice: true });
    const app = await buildApp(deps);
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        username: 'admin.user',
        password: 'correct horse battery staple',
      },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('ADMIN_DEVICE_SESSION_REQUIRED');
    expect(deps.createSessionCalls()).toBe(0);
    expect(deps.auditEvents()).toEqual([
      expect.objectContaining({
        actor_type: 'identity',
        actor_id: identityId,
        action: 'auth.login',
        result: 'denied',
        details: { reason: 'admin_device_binding_required' },
      }),
    ]);
    await app.close();
  });

  it('still allows non-admin local password login when admin-device binding is required for administrators', async () => {
    const deps = await dependencies({ roles: [], requireAdminDevice: true });
    const app = await buildApp(deps);
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        username: 'admin.user',
        password: 'correct horse battery staple',
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      identity: { id: identityId },
      roles: [],
      authentication_methods: ['pwd'],
    });
    expect(deps.createSessionCalls()).toBe(1);
    await app.close();
  });
});
