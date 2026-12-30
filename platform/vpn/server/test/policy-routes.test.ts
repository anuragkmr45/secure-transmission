import Fastify, { type FastifyInstance } from 'fastify';
import { describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import type { AppConfig } from '../src/config.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerPolicyRoutes } from '../src/routes/policy.js';
import type { ControlPlaneStore } from '../src/store/types.js';
import type {
  Application,
  Device,
  DevicePostureReport,
  DeviceTunnelCredential,
  Identity,
  Policy,
  Principal,
} from '../src/types.js';

const now = '2026-07-23T00:00:00.000Z';
const identity: Identity = {
  id: '33333333-3333-4333-8333-333333333333',
  username: 'demo.admin',
  display_name: 'Demo Admin',
  kind: 'user',
  status: 'active',
  groups: [],
  roles: ['admin'],
  attributes: {},
  version: 1,
  created_at: now,
  updated_at: now,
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
const policy: Policy = {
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
  allowed_device_ids: [device.id],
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
const principal: Principal = {
  auth_type: 'service',
  id: '99999999-9999-4999-8999-999999999999',
  subject: '99999999-9999-4999-8999-999999999999',
  roles: [],
  permissions: ['policy:decide'],
};
const certificateThumbprint = 'a'.repeat(64);
const tunnelCredential: DeviceTunnelCredential = {
  device_id: device.id,
  certificate_thumbprint_sha256: certificateThumbprint,
  public_key_spki_sha256: null,
  status: 'active',
  not_before: device.certificate_not_before,
  not_after: device.certificate_not_after,
  revoked_at: null,
  version: 1,
  created_at: now,
  updated_at: now,
};

function acceptedPosture(receivedAt = new Date().toISOString()): DevicePostureReport {
  return {
    id: '55555555-5555-4555-8555-555555555555',
    device_id: device.id,
    generation: 1,
    nonce_sha256: 'b'.repeat(64),
    certificate_thumbprint_sha256: certificateThumbprint,
    observed_at: receivedAt,
    received_at: receivedAt,
    compared_to_report_id: null,
    report_sha256: 'c'.repeat(64),
    measurements: {},
    assessment: 'healthy',
    auto_quarantined: false,
    correlation_id: 'd'.repeat(32),
    created_at: receivedAt,
  };
}

async function buildRouteApp(
  latestPosture: DevicePostureReport | null = acceptedPosture(),
  requireExternalRuntime = false,
): Promise<FastifyInstance> {
  const app = Fastify({ logger: false });
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DomainError) {
      return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
    }
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR', message: String(error) } });
  });
  const store = {
    getIdentity: async (id: string) => (id === identity.id ? identity : null),
    getDevice: async (id: string) => (id === device.id ? device : null),
    findApplicationByFqdn: async (fqdn: string) => (fqdn === application.fqdn ? application : null),
    listPoliciesForApplication: async (applicationId: string) => (applicationId === application.id ? [policy] : []),
    getDeviceTunnelCredential: async (id: string) => id === device.id ? tunnelCredential : null,
    getLatestDevicePostureReport: async (id: string) => id === device.id ? latestPosture : null,
    getGatewayPolicyEpoch: async () => 42,
    getLatestPqcCapabilityEvidence: async () => null,
    getIntegrationSnapshot: async () => null,
  } as unknown as ControlPlaneStore;
  const audit = {
    snapshotForPrincipal: async <T>(_principal: Principal, _input: unknown, operation: (transaction: ControlPlaneStore) => Promise<T>) => operation(store),
  } as unknown as AuditService;
  const guard = {
    require: () => async (request: { principal: Principal | null }) => {
      request.principal = principal;
    },
  } as unknown as AuthGuard;
  const routeConfig = requireExternalRuntime
    ? {
        externalApplicationRuntime: {
          requireHexShield: true,
          requireHexDns: true,
          maximumSnapshotAgeSeconds: 120,
        },
      } as AppConfig
    : undefined;
  await registerPolicyRoutes(app, { store, audit, guard, ...(routeConfig ? { config: routeConfig } : {}) });
  return app;
}

describe('policy decision route', () => {
  it('returns the gateway policy epoch used to freshness-check gateway decisions', async () => {
    const app = await buildRouteApp();
    const response = await app.inject({
      method: 'POST',
      url: '/policy/decide',
      payload: {
        identity_id: identity.id,
        device_id: device.id,
        application_fqdn: application.fqdn,
        source_zone: 'demo-tunnel',
        posture_state: 'compliant',
        certificate_serial: device.certificate_serial,
        mfa: true,
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      decision: 'allow',
      reason: 'policy_matched',
      policy_id: policy.id,
      application_fqdn: application.fqdn,
      gateway_policy_epoch: 42,
      backend_pool: [{ name: 'demo-app', host: '10.81.0.10', port: 8444, protocol: 'https' }],
    });
    await app.close();
  });

  it('denies legacy unsafe published applications without returning backend targets', async () => {
    const app = Fastify({ logger: false });
    app.setErrorHandler((error, _request, reply) => {
      if (error instanceof DomainError) {
        return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
      }
      return reply.code(500).send({ error: { code: 'INTERNAL_ERROR', message: String(error) } });
    });
    const unsafeApplication = {
      ...application,
      backends: [{ name: 'demo-app', host: 'demo-app', port: 8444, protocol: 'https' as const, health_check_path: '/' }],
    };
    const store = {
      getIdentity: async (id: string) => (id === identity.id ? identity : null),
      getDevice: async (id: string) => (id === device.id ? device : null),
      findApplicationByFqdn: async (fqdn: string) => (fqdn === unsafeApplication.fqdn ? unsafeApplication : null),
      listPoliciesForApplication: async (applicationId: string) => (applicationId === unsafeApplication.id ? [policy] : []),
      getDeviceTunnelCredential: async (id: string) => id === device.id ? tunnelCredential : null,
      getLatestDevicePostureReport: async (id: string) => id === device.id ? acceptedPosture() : null,
      getGatewayPolicyEpoch: async () => 43,
      getLatestPqcCapabilityEvidence: async () => null,
    } as unknown as ControlPlaneStore;
    const audit = {
      snapshotForPrincipal: async <T>(_principal: Principal, _input: unknown, operation: (transaction: ControlPlaneStore) => Promise<T>) => operation(store),
    } as unknown as AuditService;
    const guard = {
      require: () => async (request: { principal: Principal | null }) => {
        request.principal = principal;
      },
    } as unknown as AuthGuard;
    await registerPolicyRoutes(app, { store, audit, guard });
    const response = await app.inject({
      method: 'POST',
      url: '/policy/decide',
      payload: {
        identity_id: identity.id,
        device_id: device.id,
        application_fqdn: unsafeApplication.fqdn,
        source_zone: 'demo-tunnel',
        posture_state: 'compliant',
        certificate_serial: device.certificate_serial,
        mfa: true,
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      decision: 'deny',
      reason: 'application_manifest_invalid',
      application_fqdn: unsafeApplication.fqdn,
      gateway_policy_epoch: 43,
      backend_pool: [],
    });
    await app.close();
  });

  it('changes an otherwise allowed decision to deny when external runtime authority is missing', async () => {
    const app = await buildRouteApp(acceptedPosture(), true);
    const response = await app.inject({
      method: 'POST',
      url: '/policy/decide',
      payload: {
        identity_id: identity.id,
        device_id: device.id,
        application_fqdn: application.fqdn,
        source_zone: 'demo-tunnel',
        posture_state: 'compliant',
        certificate_serial: device.certificate_serial,
        mfa: true,
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      decision: 'deny',
      reason: 'external_runtime_hexshield_snapshot_missing',
      backend_pool: [],
    });
    await app.close();
  });

  it.each([
    ['missing', null, 'device_posture_missing'],
    [
      'stale',
      acceptedPosture(new Date(Date.now() - 901_000).toISOString()),
      'device_posture_stale',
    ],
  ] as const)('returns an authoritative deny for %s device posture', async (_name, posture, reason) => {
    const app = await buildRouteApp(posture);
    const response = await app.inject({
      method: 'POST',
      url: '/policy/decide',
      payload: {
        identity_id: identity.id,
        device_id: device.id,
        application_fqdn: application.fqdn,
        source_zone: 'demo-tunnel',
        posture_state: 'compliant',
        certificate_serial: device.certificate_serial,
        mfa: true,
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      decision: 'deny',
      reason,
      backend_pool: [],
    });
    await app.close();
  });
});
