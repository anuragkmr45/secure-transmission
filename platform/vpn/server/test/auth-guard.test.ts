import { describe, expect, it } from 'vitest';
import type { AppConfig } from '../src/config.js';
import { deriveCsrfToken, hashOpaqueToken } from '../src/auth/crypto.js';
import { DomainError } from '../src/errors.js';
import { AuthGuard, SESSION_COOKIE } from '../src/http/auth-guard.js';
import type { ControlPlaneStore, ServiceTokenPrincipalRecord, SessionPrincipalRecord } from '../src/store/types.js';
import type { AuthSession, Identity } from '../src/types.js';

const sessionSecret = 'session-secret-with-at-least-32-bytes';
const token = 'st_session_' + 'x'.repeat(43);
const tokenHash = hashOpaqueToken(token, sessionSecret);
const serviceTokenValue = 'service_token_' + 'y'.repeat(43);
const serviceTokenHash = hashOpaqueToken(serviceTokenValue, sessionSecret);
const now = '2026-07-24T00:00:00.000Z';
const identityAuthEpoch = 1;

function futureIso(): string {
  return new Date(Date.now() + 3_600_000).toISOString();
}

function pastIso(): string {
  return new Date(Date.now() - 3_600_000).toISOString();
}

const identity: Identity = {
  id: '11111111-1111-4111-8111-111111111111',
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

function session(overrides: Partial<AuthSession> = {}): AuthSession {
  return {
    id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    identity_id: identity.id,
    auth_epoch: identityAuthEpoch,
    roles: ['admin'],
    authentication_methods: ['oidc', 'totp'],
    authenticated_at: now,
    mfa_authenticated_at: now,
    admin_device_id: 'admin-laptop-01',
    expires_at: futureIso(),
    revoked_at: null,
    ...overrides,
  };
}

function config(allowedDeviceIds: string[], adminPortalBaseUrl?: URL): AppConfig {
  return {
    sessionSecret,
    oidcSessionBridge: {
      adminDeviceBinding: {
        requiredForAdminSessions: true,
        allowedDeviceIds,
      },
    },
    publicBaseUrl: new URL('https://admin.example.test'),
    ...(adminPortalBaseUrl ? { adminPortalBaseUrl } : {}),
  } as AppConfig;
}

function request() {
  return {
    headers: {},
    cookies: { [SESSION_COOKIE]: token },
    method: 'GET',
    principal: null,
  };
}

function serviceRequest() {
  return {
    headers: { authorization: `Bearer ${serviceTokenValue}` },
    cookies: {},
    method: 'GET',
    principal: null,
  };
}

function guardFor(
  record: SessionPrincipalRecord,
  allowedDeviceIds: string[],
  adminPortalBaseUrl?: URL,
): AuthGuard {
  const store = {
    findSessionByTokenHash: async (input: string) => (input === tokenHash ? record : null),
  } as unknown as ControlPlaneStore;
  return new AuthGuard(store, config(allowedDeviceIds, adminPortalBaseUrl));
}

function mutationRequest(origin: string, csrfToken = deriveCsrfToken(session().id, sessionSecret)) {
  return {
    headers: { origin, 'x-csrf-token': csrfToken },
    cookies: { [SESSION_COOKIE]: token },
    method: 'POST',
    raw: { url: '/api/v1/policies' },
    principal: null,
  };
}

function sessionRecord(overrides: Partial<SessionPrincipalRecord> = {}): SessionPrincipalRecord {
  return {
    identity,
    session: session(),
    identity_auth_epoch: identityAuthEpoch,
    ...overrides,
  };
}

function serviceToken(overrides: Partial<ServiceTokenPrincipalRecord> = {}): ServiceTokenPrincipalRecord {
  return {
    id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    name: 'gateway-a-token',
    roles: ['gateway'],
    permissions: ['tunnel:write', 'gateway:read'],
    gateway_id: 'gateway-a',
    mtls_certificate_thumbprint_sha256: 'ab'.repeat(32),
    expires_at: futureIso(),
    last_used_at: null,
    revoked_at: null,
    created_by: null,
    created_at: now,
    active: true,
    ...overrides,
  };
}

function serviceGuardFor(record: ServiceTokenPrincipalRecord | null): { guard: AuthGuard; touched: string[] } {
  const touched: string[] = [];
  const store = {
    findServiceTokenByHash: async (input: string) => (input === serviceTokenHash ? record : null),
    touchServiceToken: async (id: string) => { touched.push(id); },
  } as unknown as ControlPlaneStore;
  return { guard: new AuthGuard(store, config([])), touched };
}

describe('administrator device session guard', () => {
  it('accepts browser mutations from both the public and configured administrator portal origins', async () => {
    const record = sessionRecord();
    const adminPortalBaseUrl = new URL('https://admin-listener.example.test:8443');

    for (const origin of ['https://admin.example.test', adminPortalBaseUrl.origin]) {
      const authenticatedRequest = mutationRequest(origin);
      await guardFor(record, ['admin-laptop-01'], adminPortalBaseUrl)
        .authenticate(authenticatedRequest as never, null as never);
      expect(authenticatedRequest.principal).toMatchObject({ auth_type: 'session' });
    }
  });

  it('rejects unconfigured origins and still requires CSRF validation for the administrator portal origin', async () => {
    const record = sessionRecord();
    const adminPortalBaseUrl = new URL('https://admin-listener.example.test');

    await expect(
      guardFor(record, ['admin-laptop-01'])
        .authenticate(mutationRequest(adminPortalBaseUrl.origin) as never, null as never),
    ).rejects.toMatchObject({ code: 'INVALID_ORIGIN', statusCode: 403 } satisfies Partial<DomainError>);

    await expect(
      guardFor(record, ['admin-laptop-01'], adminPortalBaseUrl)
        .authenticate(mutationRequest(adminPortalBaseUrl.origin, 'invalid-csrf-token') as never, null as never),
    ).rejects.toMatchObject({ code: 'INVALID_CSRF_TOKEN', statusCode: 403 } satisfies Partial<DomainError>);
  });

  it('accepts an administrator session from a still-commissioned admin device', async () => {
    const record = sessionRecord();
    const authenticatedRequest = request();

    await guardFor(record, ['admin-laptop-01']).authenticate(authenticatedRequest as never, null as never);

    expect(authenticatedRequest.principal).toMatchObject({
      auth_type: 'session',
      roles: ['admin'],
      admin_device_id: 'admin-laptop-01',
    });
  });

  it('rejects an administrator session whose admin device binding is missing', async () => {
    const record = sessionRecord({ session: session({ admin_device_id: null }) });

    await expect(
      guardFor(record, ['admin-laptop-01']).authenticate(request() as never, null as never),
    ).rejects.toMatchObject({
      code: 'ADMIN_DEVICE_SESSION_REQUIRED',
      statusCode: 403,
    } satisfies Partial<DomainError>);
  });

  it('rejects an administrator session when the bound admin device is no longer commissioned', async () => {
    const record = sessionRecord({ session: session({ admin_device_id: 'retired-admin-laptop' }) });

    await expect(
      guardFor(record, ['admin-laptop-01']).authenticate(request() as never, null as never),
    ).rejects.toMatchObject({
      code: 'ADMIN_DEVICE_SESSION_NOT_COMMISSIONED',
      statusCode: 403,
    } satisfies Partial<DomainError>);
  });

  it('defensively rejects stale session records returned by a store adapter', async () => {
    await expect(
      guardFor(sessionRecord({ session: session({ expires_at: pastIso() }) }), ['admin-laptop-01'])
        .authenticate(request() as never, null as never),
    ).rejects.toMatchObject({
      code: 'UNAUTHENTICATED',
      statusCode: 401,
    } satisfies Partial<DomainError>);

    await expect(
      guardFor(sessionRecord({ session: session({ revoked_at: now }) }), ['admin-laptop-01'])
        .authenticate(request() as never, null as never),
    ).rejects.toMatchObject({
      code: 'UNAUTHENTICATED',
      statusCode: 401,
    } satisfies Partial<DomainError>);

    await expect(
      guardFor(sessionRecord({ identity: { ...identity, status: 'disabled' } }), ['admin-laptop-01'])
        .authenticate(request() as never, null as never),
    ).rejects.toMatchObject({
      code: 'UNAUTHENTICATED',
      statusCode: 401,
    } satisfies Partial<DomainError>);

    await expect(
      guardFor(sessionRecord({ session: session({ expires_at: 'not-a-timestamp' }) }), ['admin-laptop-01'])
        .authenticate(request() as never, null as never),
    ).rejects.toMatchObject({
      code: 'UNAUTHENTICATED',
      statusCode: 401,
    } satisfies Partial<DomainError>);
  });

  it('defensively rejects sessions whose auth epoch no longer matches the identity', async () => {
    await expect(
      guardFor(sessionRecord({ session: session({ auth_epoch: identityAuthEpoch - 1 }) }), ['admin-laptop-01'])
        .authenticate(request() as never, null as never),
    ).rejects.toMatchObject({
      code: 'UNAUTHENTICATED',
      statusCode: 401,
    } satisfies Partial<DomainError>);
  });

  it('defensively rejects sessions whose identity binding does not match the returned identity', async () => {
    await expect(
      guardFor(sessionRecord({
        session: session({ identity_id: '22222222-2222-4222-8222-222222222222' }),
      }), ['admin-laptop-01']).authenticate(request() as never, null as never),
    ).rejects.toMatchObject({
      code: 'UNAUTHENTICATED',
      statusCode: 401,
    } satisfies Partial<DomainError>);
  });

  it('rejects delegated policy administrators without an admin-device binding', async () => {
    const delegatedIdentity = { ...identity, roles: ['security_admin'] };
    const record = sessionRecord({
      identity: delegatedIdentity,
      session: session({ roles: ['security_admin'], admin_device_id: null }),
    });

    await expect(
      guardFor(record, ['admin-laptop-01']).authenticate(request() as never, null as never),
    ).rejects.toMatchObject({
      code: 'ADMIN_DEVICE_SESSION_REQUIRED',
      statusCode: 403,
    } satisfies Partial<DomainError>);
  });

  it('accepts delegated policy administrators from still-commissioned admin devices', async () => {
    const delegatedIdentity = { ...identity, roles: ['security_admin'] };
    const record = sessionRecord({
      identity: delegatedIdentity,
      session: session({ roles: ['security_admin'], admin_device_id: 'admin-laptop-01' }),
    });
    const authenticatedRequest = request();

    await guardFor(record, ['admin-laptop-01']).authenticate(authenticatedRequest as never, null as never);

    expect(authenticatedRequest.principal).toMatchObject({
      auth_type: 'session',
      roles: ['security_admin'],
      admin_device_id: 'admin-laptop-01',
    });
  });

  it('does not require an admin-device binding for non-admin sessions', async () => {
    const nonAdminIdentity = { ...identity, roles: [] };
    const record = sessionRecord({
      identity: nonAdminIdentity,
      session: session({ roles: [], admin_device_id: null }),
    });
    const authenticatedRequest = request();

    await guardFor(record, ['admin-laptop-01']).authenticate(authenticatedRequest as never, null as never);

    expect(authenticatedRequest.principal).toMatchObject({
      auth_type: 'session',
      roles: [],
      admin_device_id: null,
    });
  });
});

describe('service token guard', () => {
  it('accepts an active unexpired service token and records usage', async () => {
    const { guard, touched } = serviceGuardFor(serviceToken());
    const authenticatedRequest = serviceRequest();

    await guard.authenticate(authenticatedRequest as never, null as never);

    expect(authenticatedRequest.principal).toMatchObject({
      auth_type: 'service',
      id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      gateway_id: 'gateway-a',
    });
    expect(touched).toEqual(['bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb']);
  });

  it('defensively rejects stale service token records returned by a store adapter', async () => {
    for (const record of [
      serviceToken({ active: false }),
      serviceToken({ expires_at: pastIso() }),
      serviceToken({ expires_at: 'not-a-timestamp' }),
      serviceToken({ revoked_at: now }),
    ]) {
      const { guard, touched } = serviceGuardFor(record);

      await expect(
        guard.authenticate(serviceRequest() as never, null as never),
      ).rejects.toMatchObject({
        code: 'UNAUTHENTICATED',
        statusCode: 401,
      } satisfies Partial<DomainError>);
      expect(touched).toEqual([]);
    }
  });
});
