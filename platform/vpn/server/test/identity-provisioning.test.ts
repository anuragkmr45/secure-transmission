import Fastify from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import { verifyPassword } from '../src/auth/crypto.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerRegistryRoutes } from '../src/routes/registry.js';
import type { ControlPlaneStore, ReplaceIdentityInput } from '../src/store/types.js';
import type { Identity, Principal } from '../src/types.js';

const now = new Date().toISOString();
const admin: Principal = {
  auth_type: 'session',
  id: '11111111-1111-4111-8111-111111111111',
  subject: '11111111-1111-4111-8111-111111111111',
  roles: ['admin'],
  permissions: [],
  session_id: '22222222-2222-4222-8222-222222222222',
  authentication_methods: ['pwd', 'totp'],
  mfa_authenticated_at: now,
};
const createdIdentity: Identity = {
  id: '33333333-3333-4333-8333-333333333333',
  username: 'demo.user',
  display_name: 'Demo User',
  kind: 'user',
  status: 'active',
  groups: ['Demo'],
  roles: [],
  attributes: {},
  version: 1,
  created_at: now,
  updated_at: now,
};

const openApps: Array<ReturnType<typeof Fastify>> = [];
afterEach(async () => Promise.all(openApps.splice(0).map((app) => app.close())));

async function fixture(actor: Principal = admin) {
  const operations: string[] = [];
  let encryptedSecret = '';
  const store = {
    createIdentity: async () => {
      operations.push('create-identity');
      return createdIdentity;
    },
    upsertIdentityMfa: async (_identityId: string, encrypted: string) => {
      operations.push('store-totp');
      encryptedSecret = encrypted;
      return {
        identity_id: createdIdentity.id,
        encrypted_secret: encrypted,
        confirmed_at: null,
        last_used_step: null,
      };
    },
    confirmIdentityMfa: async () => {
      operations.push('activate-totp');
      return true;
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
    require: () => async (request: { principal: Principal | null }) => {
      request.principal = actor;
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
  await registerRegistryRoutes(app, {
    store,
    audit,
    guard,
    fieldEncryptionKey: 'field-key-with-at-least-thirty-two-bytes',
  });
  openApps.push(app);
  return { app, operations, encryptedSecret: () => encryptedSecret };
}

async function identityUpdateFixture(identity: Identity = { ...createdIdentity, version: 7 }, actor: Principal = admin) {
  const operations: string[] = [];
  const replaceInputs: ReplaceIdentityInput[] = [];
  const revokedIdentityIds: string[] = [];
  let current = identity;
  const store = {
    getIdentity: async (id: string) => (id === current.id ? current : null),
    hasOtherActiveAdmin: async () => true,
    replaceIdentity: async (id: string, input: ReplaceIdentityInput) => {
      operations.push(`replace:${String(input.invalidate_sessions)}`);
      replaceInputs.push(input);
      if (id !== current.id || input.expected_version !== current.version) return null;
      current = {
        ...current,
        username: input.username,
        display_name: input.display_name,
        kind: input.kind,
        status: input.status,
        groups: input.groups,
        roles: input.roles,
        attributes: input.attributes,
        version: current.version + 1,
        updated_at: new Date().toISOString(),
      };
      return current;
    },
    revokeAllIdentitySessions: async (id: string) => {
      operations.push('revoke-sessions');
      revokedIdentityIds.push(id);
      return 3;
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
    require: () => async (request: { principal: Principal | null }) => {
      request.principal = actor;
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
  await registerRegistryRoutes(app, {
    store,
    audit,
    guard,
    fieldEncryptionKey: 'field-key-with-at-least-thirty-two-bytes',
  });
  openApps.push(app);
  return {
    app,
    operations,
    replaceInputs,
    revokedIdentityIds,
    current: () => current,
  };
}

async function identityReadFixture() {
  const leakyIdentity = {
    ...createdIdentity,
    password_hash: 'scrypt$would-not-be-safe-to-return',
    locked_until: null,
    auth_epoch: 99,
    encrypted_secret: 'v1.this-is-not-for-api-responses',
    mfa_enrollment: {
      otpauth_uri: 'otpauth://totp/Secure%20Transmission:demo.user?secret=LEAK',
    },
  } as unknown as Identity;
  const store = {
    getIdentity: async (id: string) => (id === createdIdentity.id ? leakyIdentity : null),
    listIdentities: async () => ({
      items: [leakyIdentity],
      total: 1,
      page: 1,
      page_size: 25,
    }),
  } as unknown as ControlPlaneStore;
  const audit = {} as unknown as AuditService;
  const guard = {
    require: () => async (request: { principal: Principal | null }) => {
      request.principal = admin;
    },
  } as unknown as AuthGuard;
  const app = Fastify({ logger: false });
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DomainError) {
      return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
    }
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR' } });
  });
  await registerRegistryRoutes(app, {
    store,
    audit,
    guard,
    fieldEncryptionKey: 'field-key-with-at-least-thirty-two-bytes',
  });
  openApps.push(app);
  return app;
}

describe('local identity TOTP fixture provisioning', () => {
  it.each([
    {
      name: 'missing MFA method',
      actor: { ...admin, authentication_methods: ['pwd'] },
      expectedCode: 'MFA_SESSION_REQUIRED',
    },
    {
      name: 'stale MFA timestamp',
      actor: {
        ...admin,
        authentication_methods: ['pwd', 'totp'],
        mfa_authenticated_at: new Date(Date.now() - (9 * 60 * 60 * 1000)).toISOString(),
      },
      expectedCode: 'MFA_FRESHNESS_REQUIRED',
    },
  ])('rejects identity creation before mutation with $name', async ({ actor, expectedCode }) => {
    const test = await fixture(actor);
    const response = await test.app.inject({
      method: 'POST',
      url: '/identities',
      payload: {
        username: createdIdentity.username,
        display_name: createdIdentity.display_name,
        kind: 'user',
        status: 'active',
        groups: ['Demo'],
        roles: [],
        attributes: {},
        password: 'correct horse battery staple',
        provision_totp: true,
      },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe(expectedCode);
    expect(test.operations).toEqual([]);
  });

  it('atomically provisions encrypted TOTP and returns a one-time QR image', async () => {
    const test = await fixture();
    const response = await test.app.inject({
      method: 'POST',
      url: '/identities',
      payload: {
        username: createdIdentity.username,
        display_name: createdIdentity.display_name,
        kind: 'user',
        status: 'active',
        groups: ['Demo'],
        roles: [],
        attributes: {},
        password: 'correct horse battery staple',
        provision_totp: true,
      },
    });
    expect(response.statusCode).toBe(201);
    expect(test.operations).toEqual(['create-identity', 'store-totp', 'activate-totp']);
    expect(test.encryptedSecret()).toMatch(/^v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u);
    const body = response.json();
    expect(body.mfa_enrollment.otpauth_uri).toMatch(
      /^otpauth:\/\/totp\/Secure%20Transmission%3Ademo\.user\?/u,
    );
    expect(body.mfa_enrollment.qr_code_data_uri).toMatch(/^data:image\/svg\+xml;base64,/u);
    const svg = Buffer.from(
      body.mfa_enrollment.qr_code_data_uri.slice('data:image/svg+xml;base64,'.length),
      'base64',
    ).toString('utf8');
    expect(svg).toContain('<svg');
    expect(svg).not.toContain('correct horse battery staple');
    expect(body.password_hash).toBeUndefined();
    expect(body.locked_until).toBeUndefined();
    expect(body.auth_epoch).toBeUndefined();
  });

  it('rejects TOTP provisioning for a service identity before mutation', async () => {
    const test = await fixture();
    const response = await test.app.inject({
      method: 'POST',
      url: '/identities',
      payload: {
        username: 'service.fixture',
        display_name: 'Service Fixture',
        kind: 'service',
        status: 'active',
        groups: [],
        roles: [],
        attributes: {},
        password: 'correct horse battery staple',
        provision_totp: true,
      },
    });
    expect(response.statusCode).toBe(422);
    expect(response.json().error.code).toBe('INVALID_MFA_PROVISIONING');
    expect(test.operations).toEqual([]);
  });
});

describe('local identity registry response hygiene', () => {
  it('strips password, auth-epoch, and MFA enrollment internals from identity reads', async () => {
    const app = await identityReadFixture();
    const detailResponse = await app.inject({
      method: 'GET',
      url: `/identities/${createdIdentity.id}`,
    });
    expect(detailResponse.statusCode).toBe(200);
    const detail = detailResponse.json();
    expect(detail).toMatchObject({
      id: createdIdentity.id,
      username: createdIdentity.username,
      display_name: createdIdentity.display_name,
    });
    expect(detail.password_hash).toBeUndefined();
    expect(detail.locked_until).toBeUndefined();
    expect(detail.auth_epoch).toBeUndefined();
    expect(detail.encrypted_secret).toBeUndefined();
    expect(detail.mfa_enrollment).toBeUndefined();

    const listResponse = await app.inject({
      method: 'GET',
      url: '/identities',
    });
    expect(listResponse.statusCode).toBe(200);
    const list = listResponse.json();
    expect(list.items).toHaveLength(1);
    expect(list.items[0]).toMatchObject({
      id: createdIdentity.id,
      username: createdIdentity.username,
    });
    expect(list.items[0].password_hash).toBeUndefined();
    expect(list.items[0].locked_until).toBeUndefined();
    expect(list.items[0].auth_epoch).toBeUndefined();
    expect(list.items[0].encrypted_secret).toBeUndefined();
    expect(list.items[0].mfa_enrollment).toBeUndefined();
  });
});

describe('local identity lifecycle security invalidation', () => {
  it.each([
    {
      name: 'missing MFA method',
      actor: { ...admin, authentication_methods: ['pwd'] },
      expectedCode: 'MFA_SESSION_REQUIRED',
    },
    {
      name: 'stale MFA timestamp',
      actor: {
        ...admin,
        authentication_methods: ['pwd', 'totp'],
        mfa_authenticated_at: new Date(Date.now() - (9 * 60 * 60 * 1000)).toISOString(),
      },
      expectedCode: 'MFA_FRESHNESS_REQUIRED',
    },
  ])('rejects identity security updates before mutation with $name', async ({ actor, expectedCode }) => {
    const test = await identityUpdateFixture({ ...createdIdentity, version: 7 }, actor);
    const response = await test.app.inject({
      method: 'PATCH',
      url: `/identities/${createdIdentity.id}`,
      payload: {
        expected_version: 7,
        password: 'new password with enough entropy',
      },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe(expectedCode);
    expect(test.operations).toEqual([]);
    expect(test.revokedIdentityIds).toEqual([]);
  });

  it('hashes password resets, requests auth-epoch advancement, and revokes active sessions for tunnel termination', async () => {
    const test = await identityUpdateFixture();
    const newPassword = 'new password with enough entropy';
    const response = await test.app.inject({
      method: 'PATCH',
      url: `/identities/${createdIdentity.id}`,
      payload: {
        expected_version: 7,
        password: newPassword,
      },
    });
    expect(response.statusCode).toBe(200);
    expect(test.operations).toEqual(['replace:true', 'revoke-sessions']);
    expect(test.revokedIdentityIds).toEqual([createdIdentity.id]);
    expect(test.replaceInputs).toHaveLength(1);
    const [input] = test.replaceInputs;
    expect(input!.invalidate_sessions).toBe(true);
    expect(input!.password_hash).toMatch(/^scrypt\$/u);
    expect(input!.password_hash).not.toContain(newPassword);
    await expect(verifyPassword(newPassword, input!.password_hash!)).resolves.toBe(true);
  });

  it.each([
    {
      label: 'status disable',
      payload: { expected_version: 7, status: 'disabled' },
      expected: { status: 'disabled', roles: createdIdentity.roles },
    },
    {
      label: 'role change',
      payload: { expected_version: 7, roles: ['security_admin'] },
      expected: { status: createdIdentity.status, roles: ['security_admin'] },
    },
  ])('requests session invalidation and revocation on $label', async ({ payload, expected }) => {
    const test = await identityUpdateFixture();
    const response = await test.app.inject({
      method: 'PATCH',
      url: `/identities/${createdIdentity.id}`,
      payload,
    });
    expect(response.statusCode).toBe(200);
    expect(test.operations).toEqual(['replace:true', 'revoke-sessions']);
    expect(test.revokedIdentityIds).toEqual([createdIdentity.id]);
    expect(test.replaceInputs[0]).toMatchObject({
      expected_version: 7,
      invalidate_sessions: true,
      status: expected.status,
      roles: expected.roles,
    });
  });

  it('does not revoke sessions or advance the auth epoch for harmless profile edits', async () => {
    const test = await identityUpdateFixture();
    const response = await test.app.inject({
      method: 'PATCH',
      url: `/identities/${createdIdentity.id}`,
      payload: {
        expected_version: 7,
        display_name: 'Renamed Demo User',
      },
    });
    expect(response.statusCode).toBe(200);
    expect(test.operations).toEqual(['replace:false']);
    expect(test.revokedIdentityIds).toEqual([]);
    expect(test.replaceInputs[0]).toMatchObject({
      display_name: 'Renamed Demo User',
      invalidate_sessions: false,
    });
    expect(test.current().display_name).toBe('Renamed Demo User');
  });
});
