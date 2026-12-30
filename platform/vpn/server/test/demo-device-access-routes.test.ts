import Fastify, { type FastifyInstance } from 'fastify';
import { describe, expect, it } from 'vitest';
import { hasPermission, type Permission } from '../src/auth/rbac.js';
import type { AuditService } from '../src/audit/service.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerDemoDeviceAccessRoutes } from '../src/routes/demo-device-access.js';
import type { ControlPlaneStore } from '../src/store/types.js';
import type { Application, Device, IdentityWithCredential, Policy, Principal } from '../src/types.js';

const now = '2026-07-23T00:00:00.000Z';
const identity: IdentityWithCredential = {
  id: '33333333-3333-4333-8333-333333333333',
  username: 'demo.admin',
  display_name: 'Demo Admin',
  kind: 'user',
  status: 'active',
  groups: [],
  roles: ['admin'],
  attributes: {},
  password_hash: null,
  locked_until: null,
  auth_epoch: 1,
  version: 1,
  created_at: now,
  updated_at: now,
};
const secondIdentity: IdentityWithCredential = {
  ...identity,
  id: '66666666-6666-4666-8666-666666666666',
  username: 'finance.user',
  display_name: 'Finance User',
  roles: [],
};
const device: Device = {
  id: '44444444-4444-4444-8444-444444444444',
  external_id: 'demo-client-01',
  hostname: 'demo-client-01.test',
  serial_number: 'DEMO-CLIENT-01',
  owner_identity_id: identity.id,
  device_group: 'Managed',
  certificate_serial: 'AABBCC',
  certificate_status: 'valid',
  certificate_not_before: '2026-07-22T00:00:00.000Z',
  certificate_not_after: '2036-07-24T00:00:00.000Z',
  certificate_revoked_at: null,
  posture_state: 'compliant',
  status: 'active',
  attributes: {},
  last_seen_at: now,
  version: 1,
  created_at: now,
  updated_at: now,
};
const application: Application = {
  id: '22222222-2222-4222-8222-222222222222',
  name: 'Restricted Secure Tunnel Demo',
  fqdn: 'restricted-app.campus.internal',
  business_owner: 'Demo Owner',
  technical_owner: 'Demo Operator',
  criticality: 'medium',
  status: 'published',
  vip_address: '10.80.0.10',
  listener_protocol: 'tcp',
  listener_port: 9443,
  backends: [{ name: 'demo-app', host: '10.81.0.10', port: 8444, protocol: 'https', health_check_path: '/' }],
  tls_mode: 'reencrypt',
  certificate_profile: 'demo',
  logging_profile: 'full',
  metadata: {},
  version: 1,
  created_at: now,
  updated_at: now,
};

function policyFixture(allowedDeviceIds: string[] = []): Policy {
  return {
    id: '11111111-1111-4111-8111-111111111111',
    application_id: application.id,
    name: 'Demo tunnel registered-device allowlist',
    description: 'demo',
    effect: 'allow',
    priority: 100,
    enabled: true,
    principal_mode: 'SELECTED_IDENTITIES',
    allowed_identity_ids: [identity.id],
    allowed_user_groups: [],
    allowed_device_ids: allowedDeviceIds,
    allowed_device_groups: [],
    allowed_source_zones: ['demo-tunnel'],
    required_posture: 'compliant',
    require_mfa: true,
    session_ttl_seconds: 300,
    conditions: {},
    version: 1,
    created_at: now,
    updated_at: now,
  };
}

const adminPrincipal: Principal = {
  auth_type: 'session',
  id: identity.id,
  subject: identity.id,
  roles: ['admin'],
  permissions: [],
  session_id: 'session-1',
  auth_epoch: 1,
  authentication_methods: ['password', 'totp'],
  authenticated_at: now,
  mfa_authenticated_at: now,
};

const servicePrincipal: Principal = {
  auth_type: 'service',
  id: '99999999-9999-4999-8999-999999999999',
  subject: '99999999-9999-4999-8999-999999999999',
  roles: ['admin'],
  permissions: ['policies:write'],
};
const nonPrivilegedSessionPrincipal: Principal = {
  ...adminPrincipal,
  roles: ['operator'],
  permissions: [],
};

async function buildRouteApp(options: {
  demoBootstrapEnabled: boolean;
  principal: Principal;
  allowedDeviceIds?: string[];
}): Promise<{ app: FastifyInstance; policy: () => Policy }> {
  const app = Fastify({ logger: false });
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DomainError) {
      return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
    }
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR', message: String(error) } });
  });

  let policy = policyFixture(options.allowedDeviceIds ?? []);
  let gatewayPolicyEpoch = 7;
  const store = {
    findApplicationByFqdn: async (fqdn: string) => (fqdn === application.fqdn ? application : null),
    listPoliciesForApplication: async (applicationId: string) => (applicationId === application.id ? [policy] : []),
    listDevices: async () => ({ items: [device], total: 1, page: 1, page_size: 500 }),
    getDevice: async (id: string) => (id === device.id ? device : null),
    findIdentityByUsername: async (username: string) => {
      if (username === identity.username) return identity;
      if (username === secondIdentity.username) return secondIdentity;
      return null;
    },
    getIdentity: async (id: string) => {
      if (id === identity.id) return identity;
      if (id === secondIdentity.id) return secondIdentity;
      return null;
    },
    replacePolicy: async (id: string, input: {
      expected_version: number;
      allowed_device_ids: string[];
      principal_mode: Policy['principal_mode'];
      allowed_identity_ids: string[];
      allowed_user_groups: string[];
    }) => {
      if (id !== policy.id || input.expected_version !== policy.version) return null;
      policy = {
        ...policy,
        allowed_device_ids: input.allowed_device_ids,
        principal_mode: input.principal_mode,
        allowed_identity_ids: input.allowed_identity_ids,
        allowed_user_groups: input.allowed_user_groups,
        version: policy.version + 1,
      };
      gatewayPolicyEpoch += 1;
      return policy;
    },
    getGatewayPolicyEpoch: async () => gatewayPolicyEpoch,
  } as unknown as ControlPlaneStore;

  const audit = {
    mutateForPrincipal: async <T>(_principal: Principal, _input: unknown, operation: (transaction: ControlPlaneStore) => Promise<T>) => operation(store),
    snapshotForPrincipal: async <T>(_principal: Principal, _input: unknown, operation: (transaction: ControlPlaneStore) => Promise<T>) => operation(store),
  } as unknown as AuditService;
  const guard = {
    require: (permission: Permission) => async (request: { principal: Principal | null }) => {
      request.principal = options.principal;
      if (!hasPermission(options.principal, permission)) {
        throw new DomainError('FORBIDDEN', 'Permission denied', 403);
      }
    },
  } as unknown as AuthGuard;

  await registerDemoDeviceAccessRoutes(app, {
    store,
    audit,
    guard,
    demoBootstrapEnabled: options.demoBootstrapEnabled,
  });
  return { app, policy: () => policy };
}

describe('demo device-access route', () => {
  it('stays disabled unless the demo bootstrap flag is enabled', async () => {
    const { app } = await buildRouteApp({ demoBootstrapEnabled: false, principal: adminPrincipal });
    const response = await app.inject({
      method: 'POST',
      url: '/demo/device-access',
      payload: { action: 'list' },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('DEMO_BOOTSTRAP_DISABLED');
    await app.close();
  });

  it('rejects service-token style principals even when they can write policies', async () => {
    const { app } = await buildRouteApp({ demoBootstrapEnabled: true, principal: servicePrincipal });
    const response = await app.inject({
      method: 'POST',
      url: '/demo/device-access',
      payload: { action: 'list' },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('DEMO_SESSION_REQUIRED');
    await app.close();
  });

  it('rejects administrator sessions that have not completed MFA', async () => {
    const { app } = await buildRouteApp({
      demoBootstrapEnabled: true,
      principal: { ...adminPrincipal, authentication_methods: ['password'], mfa_authenticated_at: null },
    });
    const response = await app.inject({
      method: 'POST',
      url: '/demo/device-access',
      payload: { action: 'list' },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('MFA_REQUIRED');
    await app.close();
  });

  it('rejects named browser sessions that lack policy-write permission', async () => {
    const { app } = await buildRouteApp({
      demoBootstrapEnabled: true,
      principal: nonPrivilegedSessionPrincipal,
    });
    const response = await app.inject({
      method: 'POST',
      url: '/demo/device-access',
      payload: { action: 'list' },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('FORBIDDEN');
    await app.close();
  });

  it('lets an MFA-authenticated admin grant, verify, and revoke exact device access', async () => {
    const { app, policy } = await buildRouteApp({ demoBootstrapEnabled: true, principal: adminPrincipal });

    const listBefore = await app.inject({
      method: 'POST',
      url: '/demo/device-access',
      payload: { action: 'list' },
    });
    expect(listBefore.statusCode).toBe(200);
    expect(listBefore.json()).toMatchObject({
      action: 'list',
      gateway_policy_epoch: 7,
      user_scope: { principal_mode: 'SELECTED_IDENTITIES', allowed_identity_ids: [identity.id] },
      devices: [{
        id: device.id,
        external_id: device.external_id,
        certificate_serial: device.certificate_serial,
        allowed: false,
      }],
    });

    const grant = await app.inject({
      method: 'POST',
      url: '/demo/device-access',
      payload: { action: 'grant', device_id: device.id },
    });
    expect(grant.statusCode).toBe(200);
    expect(grant.json()).toMatchObject({
      action: 'grant',
      changed: true,
      gateway_policy_epoch: 8,
      device: { allowed: true },
    });
    expect(policy().allowed_device_ids).toEqual([device.id]);

    const checkAllowed = await app.inject({
      method: 'POST',
      url: '/demo/device-access',
      payload: { action: 'check', device_id: device.id },
    });
    expect(checkAllowed.statusCode).toBe(200);
    expect(checkAllowed.json()).toMatchObject({
      gateway_policy_epoch: 8,
      decision: { decision: 'allow', reason: 'policy_matched' },
    });

    const revoke = await app.inject({
      method: 'POST',
      url: '/demo/device-access',
      payload: { action: 'revoke', device_id: device.id },
    });
    expect(revoke.statusCode).toBe(200);
    expect(revoke.json()).toMatchObject({
      action: 'revoke',
      changed: true,
      gateway_policy_epoch: 9,
      device: { allowed: false },
    });
    expect(policy().allowed_device_ids).toEqual([]);

    const checkDenied = await app.inject({
      method: 'POST',
      url: '/demo/device-access',
      payload: { action: 'check', device_id: device.id },
    });
    expect(checkDenied.statusCode).toBe(200);
    expect(checkDenied.json().decision).toMatchObject({ decision: 'deny', reason: 'no_matching_allow_policy' });
    await app.close();
  });

  it('switches between any-user-on-device and selected-user-on-device demo scope', async () => {
    const { app } = await buildRouteApp({
      demoBootstrapEnabled: true,
      principal: adminPrincipal,
      allowedDeviceIds: [device.id],
    });

    const allowAny = await app.inject({
      method: 'POST',
      url: '/demo/device-access',
      payload: { action: 'set-user-scope', user_scope: 'any_authenticated_on_device' },
    });
    expect(allowAny.statusCode).toBe(200);
    expect(allowAny.json()).toMatchObject({
      action: 'set-user-scope',
      changed: true,
      gateway_policy_epoch: 8,
      user_scope: { principal_mode: 'ANY_AUTHENTICATED_ON_DEVICE', allowed_identity_ids: [] },
    });

    const restrictToSecondUser = await app.inject({
      method: 'POST',
      url: '/demo/device-access',
      payload: { action: 'set-user-scope', user_scope: 'selected_identity', identity_id: secondIdentity.id },
    });
    expect(restrictToSecondUser.statusCode).toBe(200);
    expect(restrictToSecondUser.json()).toMatchObject({
      action: 'set-user-scope',
      changed: true,
      gateway_policy_epoch: 9,
      user_scope: { principal_mode: 'SELECTED_IDENTITIES', allowed_identity_ids: [secondIdentity.id] },
      selected_identity: { id: secondIdentity.id, username: secondIdentity.username },
    });

    const demoAdminDenied = await app.inject({
      method: 'POST',
      url: '/demo/device-access',
      payload: { action: 'check', device_id: device.id },
    });
    expect(demoAdminDenied.statusCode).toBe(200);
    expect(demoAdminDenied.json().decision).toMatchObject({ decision: 'deny', reason: 'no_matching_allow_policy' });

    const selectedUserAllowed = await app.inject({
      method: 'POST',
      url: '/demo/device-access',
      payload: { action: 'check', device_id: device.id, identity_username: secondIdentity.username },
    });
    expect(selectedUserAllowed.statusCode).toBe(200);
    expect(selectedUserAllowed.json().decision).toMatchObject({ decision: 'allow', reason: 'policy_matched' });
    await app.close();
  });
});
