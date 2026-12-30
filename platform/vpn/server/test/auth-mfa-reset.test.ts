import Fastify from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import { hashPassword } from '../src/auth/crypto.js';
import { encryptMfaSecret, totpCode } from '../src/auth/mfa.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerAuthRoutes } from '../src/routes/auth.js';
import type { ControlPlaneStore } from '../src/store/types.js';
import type { AppConfig } from '../src/config.js';
import type { Identity, IdentityMfa, IdentityWithCredential, Principal } from '../src/types.js';

const fieldEncryptionKey = 'field-key-with-at-least-thirty-two-bytes';
const now = new Date().toISOString();
const adminId = '11111111-1111-4111-8111-111111111111';
const targetId = '22222222-2222-4222-8222-222222222222';
const adminSecret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';

const adminIdentity: Identity = {
  id: adminId,
  username: 'admin.user',
  display_name: 'Admin User',
  kind: 'user',
  status: 'active',
  groups: [],
  roles: ['admin'],
  attributes: {},
  version: 1,
  created_at: now,
  updated_at: now,
};

const targetIdentity: Identity = {
  id: targetId,
  username: 'target.user',
  display_name: 'Target User',
  kind: 'user',
  status: 'active',
  groups: [],
  roles: [],
  attributes: {},
  version: 1,
  created_at: now,
  updated_at: now,
};

const adminPrincipal: Principal = {
  auth_type: 'session',
  id: adminId,
  subject: adminId,
  roles: ['admin'],
  permissions: [],
  session_id: '33333333-3333-4333-8333-333333333333',
};

const openApps: Array<ReturnType<typeof Fastify>> = [];
afterEach(async () => Promise.all(openApps.splice(0).map((app) => app.close())));

async function resetFixture() {
  const operations: string[] = [];
  let targetEncryptedSecret = '';
  const adminCredential: IdentityWithCredential = {
    ...adminIdentity,
    password_hash: await hashPassword('correct horse battery staple'),
    locked_until: null,
    auth_epoch: 3,
  };
  const adminMfa: IdentityMfa = {
    identity_id: adminId,
    encrypted_secret: encryptMfaSecret(adminSecret, fieldEncryptionKey),
    confirmed_at: now,
    last_used_step: null,
  };
  const store = {
    getIdentity: async (id: string) => {
      if (id === adminId) return adminIdentity;
      if (id === targetId) return targetIdentity;
      return null;
    },
    findIdentityByUsername: async (username: string) => (
      username === adminIdentity.username ? adminCredential : null
    ),
    getIdentityMfa: async (id: string) => (id === adminId ? adminMfa : null),
    consumeIdentityMfaStep: async (id: string) => {
      operations.push(`consume-admin-mfa:${id}`);
      return id === adminId;
    },
    upsertIdentityMfa: async (id: string, encryptedSecret: string) => {
      operations.push(`reset-target-mfa:${id}`);
      targetEncryptedSecret = encryptedSecret;
      return {
        identity_id: id,
        encrypted_secret: encryptedSecret,
        confirmed_at: null,
        last_used_step: null,
      };
    },
    confirmIdentityMfa: async (id: string, usedStep: number) => {
      operations.push(`activate-target-mfa:${id}:${usedStep >= 0}`);
      return id === targetId && usedStep >= 0;
    },
    bumpIdentityAuthEpoch: async (id: string) => {
      operations.push(`bump-target-auth-epoch:${id}`);
      return id === targetId ? 4 : 0;
    },
    revokeAllIdentitySessions: async (id: string) => {
      operations.push(`revoke-target-sessions:${id}`);
      return id === targetId ? 2 : 0;
    },
  } as unknown as ControlPlaneStore;
  const audit = {
    mutateForPrincipal: async <T>(
      _actor: Principal,
      _input: unknown,
      operation: (transaction: ControlPlaneStore) => Promise<T>,
    ) => operation(store),
  } as unknown as AuditService;
  const guard = {
    authenticate: async (request: { principal: Principal | null }) => {
      request.principal = adminPrincipal;
    },
    require: () => async (request: { principal: Principal | null }) => {
      request.principal = adminPrincipal;
    },
  } as unknown as AuthGuard;
  const app = Fastify({ logger: false });
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DomainError) {
      return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
    }
    if (typeof error === 'object' && error !== null && 'validation' in error) {
      return reply.code(400).send({ error: { code: 'VALIDATION_ERROR' } });
    }
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR' } });
  });
  await registerAuthRoutes(app, {
    config: {
      env: 'test',
      cookieSecure: false,
      sessionTtlSeconds: 3600,
      sessionSecret: 'session-secret-with-at-least-32-bytes',
      fieldEncryptionKey,
      oidcSessionBridge: null,
    } as AppConfig,
    store,
    audit,
    guard,
  });
  openApps.push(app);
  return { app, operations, targetEncryptedSecret: () => targetEncryptedSecret };
}

describe('administrator MFA reset enrollment response', () => {
  it('returns one-time QR enrollment data without a raw top-level TOTP secret and revokes target sessions', async () => {
    const test = await resetFixture();
    const response = await test.app.inject({
      method: 'POST',
      url: `/identities/${targetId}/mfa/reset`,
      payload: {
        password: 'correct horse battery staple',
        mfa_code: totpCode(adminSecret),
      },
    });

    expect(response.statusCode).toBe(200);
    expect(test.operations).toEqual([
      `consume-admin-mfa:${adminId}`,
      `reset-target-mfa:${targetId}`,
      `activate-target-mfa:${targetId}:true`,
      `bump-target-auth-epoch:${targetId}`,
      `revoke-target-sessions:${targetId}`,
    ]);
    expect(test.targetEncryptedSecret()).toMatch(/^v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u);
    const body = response.json();
    expect(body).toMatchObject({
      identity_id: targetId,
      mfa_enrollment: {
        algorithm: 'SHA1',
        digits: 6,
        period_seconds: 30,
      },
    });
    expect(body.secret).toBeUndefined();
    expect(body.mfa_enrollment.secret).toBeUndefined();
    expect(body.mfa_enrollment.otpauth_uri).toMatch(
      /^otpauth:\/\/totp\/Secure%20Transmission%3Atarget\.user\?/u,
    );
    expect(body.mfa_enrollment.qr_code_data_uri).toMatch(/^data:image\/svg\+xml;base64,/u);
    const svg = Buffer.from(
      body.mfa_enrollment.qr_code_data_uri.slice('data:image/svg+xml;base64,'.length),
      'base64',
    ).toString('utf8');
    expect(svg).toContain('<svg');
    expect(svg).not.toContain('correct horse battery staple');
  });
});
