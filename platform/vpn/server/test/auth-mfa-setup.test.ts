import Fastify from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import { encryptMfaSecret } from '../src/auth/mfa.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerAuthRoutes } from '../src/routes/auth.js';
import type { AppConfig } from '../src/config.js';
import type { ControlPlaneStore } from '../src/store/types.js';
import type { Identity, IdentityMfa, Principal } from '../src/types.js';

const fieldEncryptionKey = 'field-key-with-at-least-thirty-two-bytes';
const now = new Date().toISOString();
const identityId = '44444444-4444-4444-8444-444444444444';

const identity: Identity = {
  id: identityId,
  username: 'client.user',
  display_name: 'Client User',
  kind: 'user',
  status: 'active',
  groups: [],
  roles: [],
  attributes: {},
  version: 1,
  created_at: now,
  updated_at: now,
};

const principal: Principal = {
  auth_type: 'session',
  id: identityId,
  subject: identityId,
  roles: [],
  permissions: [],
  session_id: '55555555-5555-4555-8555-555555555555',
};

const openApps: Array<ReturnType<typeof Fastify>> = [];
afterEach(async () => Promise.all(openApps.splice(0).map((app) => app.close())));

async function setupFixture(existingMfa: IdentityMfa | null = null) {
  const operations: string[] = [];
  let storedEncryptedSecret = '';
  const store = {
    getIdentity: async (id: string) => (id === identityId ? identity : null),
    getIdentityMfa: async (id: string) => (id === identityId ? existingMfa : null),
    upsertIdentityMfa: async (id: string, encryptedSecret: string) => {
      operations.push(`upsert-mfa:${id}`);
      storedEncryptedSecret = encryptedSecret;
      return {
        identity_id: id,
        encrypted_secret: encryptedSecret,
        confirmed_at: null,
        last_used_step: null,
      };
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
      request.principal = principal;
    },
    require: () => async (request: { principal: Principal | null }) => {
      request.principal = principal;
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
  return { app, operations, storedEncryptedSecret: () => storedEncryptedSecret };
}

describe('self-service MFA setup enrollment response', () => {
  it('returns one-time QR enrollment data without a raw top-level TOTP secret', async () => {
    const test = await setupFixture();
    const response = await test.app.inject({
      method: 'POST',
      url: '/auth/mfa/setup',
    });

    expect(response.statusCode).toBe(200);
    expect(test.operations).toEqual([`upsert-mfa:${identityId}`]);
    expect(test.storedEncryptedSecret()).toMatch(/^v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u);
    const body = response.json();
    expect(body).toMatchObject({
      algorithm: 'SHA1',
      digits: 6,
      period_seconds: 30,
    });
    expect(body.secret).toBeUndefined();
    expect(body.otpauth_uri).toMatch(/^otpauth:\/\/totp\/Secure%20Transmission%3Aclient\.user\?/u);
    expect(body.qr_code_data_uri).toMatch(/^data:image\/svg\+xml;base64,/u);
    const svg = Buffer.from(
      body.qr_code_data_uri.slice('data:image/svg+xml;base64,'.length),
      'base64',
    ).toString('utf8');
    expect(svg).toContain('<svg');
  });

  it('does not replace existing MFA without an administrator reset', async () => {
    const existingMfa: IdentityMfa = {
      identity_id: identityId,
      encrypted_secret: encryptMfaSecret('JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP', fieldEncryptionKey),
      confirmed_at: now,
      last_used_step: null,
    };
    const test = await setupFixture(existingMfa);
    const response = await test.app.inject({
      method: 'POST',
      url: '/auth/mfa/setup',
    });

    expect(response.statusCode).toBe(409);
    expect(response.json()).toMatchObject({ error: { code: 'MFA_ALREADY_CONFIGURED' } });
    expect(test.operations).toEqual([]);
  });
});
