import Fastify, { type FastifyRequest } from 'fastify';
import { describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import type { AppConfig } from '../src/config.js';
import { parseIpv4Cidr } from '../src/domain/ipv4-cidr.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerDemoOnboardingRoutes } from '../src/routes/demo-onboarding.js';
import type { ControlPlaneStore, CreateDeviceInput } from '../src/store/types.js';
import type { Device, Principal } from '../src/types.js';

const administrator: Principal = {
  auth_type: 'session',
  id: '33333333-3333-4333-8333-333333333333',
  subject: '33333333-3333-4333-8333-333333333333',
  roles: ['admin'],
  permissions: [],
  session_id: '44444444-4444-4444-8444-444444444444',
  authentication_methods: ['pwd', 'totp'],
  mfa_authenticated_at: new Date().toISOString(),
};

function testConfig(): AppConfig {
  return {
    env: 'test', host: '127.0.0.1', port: 3000, logLevel: 'silent',
    demoBootstrapEnabled: true,
    demoLanCidr: parseIpv4Cidr('192.168.1.0/24'),
    trustProxy: false, cookieSecure: false, sessionTtlSeconds: 600,
    sessionSecret: 'manual-device-session-secret-at-least-32-bytes',
    fieldEncryptionKey: 'manual-device-field-key-at-least-32-bytes',
    migrationsDir: '', publicBaseUrl: new URL('http://localhost:3000'),
    policySigning: null, releaseArtifactSigning: { format: 'legacy' },
    deviceCertificateBootstrapAuthorization: {
      hmacSecret: 'manual-device-bootstrap-secret-at-least-32-bytes',
      maximumLifetimeSeconds: 86_400,
    },
    database: { max: 1, ssl: false, connectionString: 'postgres://unused' },
  };
}

function existingDevice(): Device {
  const now = new Date().toISOString();
  return {
    id: '11111111-1111-4111-8111-111111111111',
    external_id: 'lan-aabbccddee01',
    hostname: 'existing-client',
    serial_number: null,
    owner_identity_id: null,
    device_group: 'demo-onboarding',
    certificate_serial: 'a'.repeat(32),
    certificate_status: 'valid',
    certificate_not_before: now,
    certificate_not_after: new Date(Date.now() + 86_400_000).toISOString(),
    certificate_revoked_at: null,
    posture_state: 'unknown',
    status: 'quarantined',
    attributes: {
      onboarding_workflow: 'lan-demo',
      onboarding_status: 'quarantined',
      ipv4_address: '192.168.1.20',
      mac_address: 'aa:bb:cc:dd:ee:01',
      label: 'Existing client',
    },
    last_seen_at: null,
    version: 1,
    created_at: now,
    updated_at: now,
  };
}

async function fixture(options: { devices?: Device[]; principal?: Principal } = {}) {
  const devices = [...(options.devices ?? [])];
  const createdInputs: CreateDeviceInput[] = [];
  const auditInputs: Array<Record<string, unknown>> = [];
  const store = {
    listDevices: async () => ({ items: devices, total: devices.length, page: 1, page_size: 500 }),
    createDevice: async (input: CreateDeviceInput) => {
      createdInputs.push(input);
      const now = new Date().toISOString();
      const created: Device = {
        ...input,
        id: '22222222-2222-4222-8222-222222222222',
        version: 1,
        created_at: now,
        updated_at: now,
      };
      devices.push(created);
      return created;
    },
  } as unknown as ControlPlaneStore;
  const audit = {
    mutateForPrincipal: async <T>(
      _principal: Principal,
      input: Record<string, unknown>,
      operation: (transaction: ControlPlaneStore) => Promise<T>,
    ) => {
      auditInputs.push(input);
      return operation(store);
    },
  } as unknown as AuditService;
  const guard = {
    authenticate: async (request: FastifyRequest) => {
      request.principal = options.principal ?? administrator;
    },
  } as unknown as AuthGuard;
  const app = Fastify({ logger: false });
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DomainError) {
      return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message, details: error.details } });
    }
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR', message: String(error) } });
  });
  await registerDemoOnboardingRoutes(app, { config: testConfig(), store, audit, guard });
  return { app, createdInputs, auditInputs };
}

describe('manual demo computer registration', () => {
  it('creates one normalized quarantined computer through the audited manual path', async () => {
    const value = await fixture();
    const response = await value.app.inject({
      method: 'POST',
      url: '/demo-onboarding/devices',
      payload: {
        hostname: 'CLIENT-LAPTOP',
        ipv4_address: '192.168.1.50',
        mac_address: 'AA-BB-CC-DD-EE-02',
        label: 'Reception laptop',
      },
    });

    expect(response.statusCode).toBe(201);
    expect(response.json()).toMatchObject({
      hostname: 'client-laptop',
      external_id: 'lan-aabbccddee02',
      status: 'quarantined',
      posture_state: 'unknown',
      attributes: {
        onboarding_workflow: 'lan-demo',
        onboarding_status: 'quarantined',
        ipv4_address: '192.168.1.50',
        mac_address: 'aa:bb:cc:dd:ee:02',
        label: 'Reception laptop',
      },
    });
    expect(value.createdInputs).toHaveLength(1);
    expect(value.auditInputs).toEqual([
      expect.objectContaining({
        action: 'demo.onboarding.device.create',
        details: expect.objectContaining({ registration_method: 'manual' }),
      }),
    ]);
    await value.app.close();
  });

  it('rejects existing inventory values and addresses outside the configured LAN before mutation', async () => {
    const value = await fixture({ devices: [existingDevice()] });
    const conflict = await value.app.inject({
      method: 'POST', url: '/demo-onboarding/devices',
      payload: { hostname: 'new-client', ipv4_address: '192.168.1.20', mac_address: 'AA-BB-CC-DD-EE-03' },
    });
    expect(conflict.statusCode).toBe(422);
    expect(conflict.json().error.code).toBe('DEVICE_CREATE_REJECTED');
    expect(conflict.json().error.details.errors).toEqual(expect.arrayContaining([
      expect.objectContaining({ field: 'ipv4_address', code: 'inventory_conflict' }),
    ]));

    const outside = await value.app.inject({
      method: 'POST', url: '/demo-onboarding/devices',
      payload: { hostname: 'other-client', ipv4_address: '192.168.2.50', mac_address: 'AA-BB-CC-DD-EE-04' },
    });
    expect(outside.statusCode).toBe(422);
    expect(outside.json().error.details.errors).toEqual(expect.arrayContaining([
      expect.objectContaining({ field: 'ipv4_address', code: 'outside_demo_lan' }),
    ]));
    expect(value.createdInputs).toHaveLength(0);
    expect(value.auditInputs).toHaveLength(0);
    await value.app.close();
  });

  it('requires an MFA-authenticated administrator', async () => {
    const value = await fixture({ principal: { ...administrator, roles: [] } });
    const response = await value.app.inject({
      method: 'POST', url: '/demo-onboarding/devices',
      payload: { hostname: 'client-laptop', ipv4_address: '192.168.1.50', mac_address: 'AA-BB-CC-DD-EE-02' },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('ADMIN_SESSION_REQUIRED');
    expect(value.createdInputs).toHaveLength(0);
    await value.app.close();
  });
});
