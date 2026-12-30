import Fastify, { type FastifyRequest } from 'fastify';
import { describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import type { AppConfig } from '../src/config.js';
import { parseIpv4Cidr } from '../src/domain/ipv4-cidr.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerDemoOnboardingRoutes } from '../src/routes/demo-onboarding.js';
import type { ControlPlaneStore, ReplaceDeviceInput } from '../src/store/types.js';
import type { Device, DeviceTunnelCredential, Principal } from '../src/types.js';

const endpointId = '11111111-1111-4111-8111-111111111111';
const hostId = '22222222-2222-4222-8222-222222222222';

function inventoryDevice(input: {
  id: string;
  hostname: string;
  ip: string;
  mac: string;
  classification: string;
}): Device {
  const now = new Date();
  return {
    id: input.id,
    external_id: `inventory-${input.id}`,
    hostname: input.hostname,
    serial_number: null,
    owner_identity_id: null,
    device_group: 'discovered-inventory',
    certificate_serial: input.id.replaceAll('-', '').slice(0, 32),
    certificate_status: 'valid',
    certificate_not_before: new Date(now.getTime() - 60_000).toISOString(),
    certificate_not_after: new Date(now.getTime() + 86_400_000).toISOString(),
    certificate_revoked_at: null,
    posture_state: 'compliant',
    status: 'active',
    attributes: {
      ipv4_address: input.ip,
      mac_address: input.mac,
      classification: input.classification,
      enrollment_state: 'certificate-required',
      note: 'Inventory record only',
    },
    last_seen_at: now.toISOString(),
    version: 3,
    created_at: now.toISOString(),
    updated_at: now.toISOString(),
  };
}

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

function config(): AppConfig {
  return {
    env: 'test', host: '127.0.0.1', port: 3000, logLevel: 'silent',
    demoBootstrapEnabled: true,
    demoLanCidr: parseIpv4Cidr('192.168.0.0/24'),
    trustProxy: false, cookieSecure: false, sessionTtlSeconds: 600,
    sessionSecret: 'inventory-adoption-session-secret-at-least-32-bytes',
    fieldEncryptionKey: 'inventory-adoption-field-key-at-least-32-bytes',
    migrationsDir: '', publicBaseUrl: new URL('http://localhost:3000'),
    policySigning: null, releaseArtifactSigning: { format: 'legacy' },
    deviceCertificateBootstrapAuthorization: {
      hmacSecret: 'inventory-adoption-bootstrap-secret-at-least-32-bytes',
      maximumLifetimeSeconds: 86_400,
    },
    database: { max: 1, ssl: false, connectionString: 'postgres://unused' },
  };
}

async function fixture(options: {
  devices?: Device[];
  credential?: DeviceTunnelCredential | null;
  principal?: Principal;
} = {}) {
  let devices = options.devices ?? [inventoryDevice({
    id: endpointId,
    hostname: 'CLIENT-ONE',
    ip: '192.168.0.21',
    mac: 'AA:BB:CC:DD:EE:01',
    classification: 'endpoint',
  })];
  let replacement: ReplaceDeviceInput | null = null;
  const auditInputs: unknown[] = [];
  const store = {
    listDevices: async () => ({ items: devices, total: devices.length, page: 1, page_size: 500 }),
    getDevice: async (id: string) => devices.find((device) => device.id === id) ?? null,
    getDeviceTunnelCredential: async () => options.credential ?? null,
    replaceDevice: async (id: string, input: ReplaceDeviceInput) => {
      const current = devices.find((device) => device.id === id);
      if (!current || current.version !== input.expected_version) return null;
      replacement = input;
      const updated: Device = {
        ...current,
        ...input,
        id: current.id,
        version: current.version + 1,
        created_at: current.created_at,
        updated_at: new Date().toISOString(),
      };
      devices = devices.map((device) => device.id === id ? updated : device);
      return updated;
    },
  } as unknown as ControlPlaneStore;
  const audit = {
    snapshotForPrincipal: async <T>(
      _principal: Principal,
      input: unknown,
      operation: (transaction: ControlPlaneStore) => Promise<T>,
    ) => {
      auditInputs.push(input);
      return operation(store);
    },
    mutateForPrincipal: async <T>(
      _principal: Principal,
      input: unknown,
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
      return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
    }
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR', message: String(error) } });
  });
  await registerDemoOnboardingRoutes(app, { config: config(), store, audit, guard });
  return {
    app,
    auditInputs,
    replacement: () => replacement,
  };
}

function adoptionPayload(device: Device) {
  return {
    expected_version: device.version,
    hostname: device.hostname,
    ipv4_address: device.attributes.ipv4_address,
    mac_address: device.attributes.mac_address,
  };
}

describe('demo onboarding inventory adoption', () => {
  it('lists eligible client inventory and marks the VPN/control-plane host ineligible', async () => {
    const endpoint = inventoryDevice({
      id: endpointId,
      hostname: 'CLIENT-ONE',
      ip: '192.168.0.21',
      mac: 'AA:BB:CC:DD:EE:01',
      classification: 'endpoint',
    });
    const controlPlaneHost = inventoryDevice({
      id: hostId,
      hostname: 'GRIFFINDOR',
      ip: '192.168.0.9',
      mac: '50:EE:32:98:71:7F',
      classification: 'demo-host',
    });
    const value = await fixture({ devices: [endpoint, controlPlaneHost] });
    const response = await value.app.inject({ method: 'GET', url: '/demo-onboarding/devices' });

    expect(response.statusCode).toBe(200);
    const items = response.json().items as Array<Record<string, unknown>>;
    expect(items.find((item) => item.id === endpointId)).toMatchObject({
      onboarding_eligible: true,
      activation: { state: 'not_issued' },
      device_release: { state: 'not_generated' },
    });
    expect(items.find((item) => item.id === hostId)).toMatchObject({
      onboarding_eligible: false,
      onboarding_ineligible_reason: 'control_plane_host',
    });
    await value.app.close();
  });

  it('preserves the UUID while resetting an exact endpoint inventory match to quarantined lan-demo', async () => {
    const endpoint = inventoryDevice({
      id: endpointId,
      hostname: 'CLIENT-ONE',
      ip: '192.168.0.21',
      mac: 'AA:BB:CC:DD:EE:01',
      classification: 'endpoint',
    });
    const value = await fixture({ devices: [endpoint] });
    const response = await value.app.inject({
      method: 'POST',
      url: `/demo-onboarding/devices/${endpoint.id}/adopt`,
      payload: adoptionPayload(endpoint),
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      id: endpoint.id,
      hostname: 'client-one',
      device_group: 'demo-onboarding',
      posture_state: 'unknown',
      status: 'quarantined',
      attributes: {
        classification: 'endpoint',
        enrollment_state: 'certificate-required',
        onboarding_workflow: 'lan-demo',
        onboarding_status: 'quarantined',
        ipv4_address: '192.168.0.21',
        mac_address: 'aa:bb:cc:dd:ee:01',
      },
      last_seen_at: null,
      version: endpoint.version + 1,
    });
    expect(value.replacement()).toMatchObject({
      expected_version: endpoint.version,
      certificate_status: 'valid',
      certificate_revoked_at: null,
    });
    expect(value.auditInputs).toEqual(expect.arrayContaining([
      expect.objectContaining({ action: 'demo.onboarding.device.adopt', resource_id: endpoint.id }),
    ]));
    await value.app.close();
  });

  it('rejects a stale version, mismatched inventory tuple, and an existing tunnel credential', async () => {
    const endpoint = inventoryDevice({
      id: endpointId,
      hostname: 'CLIENT-ONE',
      ip: '192.168.0.21',
      mac: 'AA:BB:CC:DD:EE:01',
      classification: 'client',
    });

    const stale = await fixture({ devices: [endpoint] });
    const staleResponse = await stale.app.inject({
      method: 'POST', url: `/demo-onboarding/devices/${endpoint.id}/adopt`,
      payload: { ...adoptionPayload(endpoint), expected_version: endpoint.version - 1 },
    });
    expect(staleResponse.statusCode).toBe(409);
    expect(staleResponse.json().error.code).toBe('DEVICE_VERSION_CONFLICT');
    expect(stale.replacement()).toBeNull();
    await stale.app.close();

    const mismatch = await fixture({ devices: [endpoint] });
    const mismatchResponse = await mismatch.app.inject({
      method: 'POST', url: `/demo-onboarding/devices/${endpoint.id}/adopt`,
      payload: { ...adoptionPayload(endpoint), ipv4_address: '192.168.0.22' },
    });
    expect(mismatchResponse.statusCode).toBe(409);
    expect(mismatchResponse.json().error.code).toBe('DEVICE_INVENTORY_MISMATCH');
    expect(mismatch.replacement()).toBeNull();
    await mismatch.app.close();

    const credential: DeviceTunnelCredential = {
      device_id: endpoint.id,
      certificate_thumbprint_sha256: 'a'.repeat(64),
      public_key_spki_sha256: 'b'.repeat(64),
      status: 'active',
      not_before: new Date(Date.now() - 60_000).toISOString(),
      not_after: new Date(Date.now() + 86_400_000).toISOString(),
      revoked_at: null,
      version: 1,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };
    const credentialed = await fixture({ devices: [endpoint], credential });
    const credentialedResponse = await credentialed.app.inject({
      method: 'POST', url: `/demo-onboarding/devices/${endpoint.id}/adopt`,
      payload: adoptionPayload(endpoint),
    });
    expect(credentialedResponse.statusCode).toBe(409);
    expect(credentialedResponse.json().error.code).toBe('DEVICE_TUNNEL_CREDENTIAL_EXISTS');
    expect(credentialed.replacement()).toBeNull();
    await credentialed.app.close();
  });

  it('rejects the VPN/control-plane host even when its inventory tuple matches exactly', async () => {
    const controlPlaneHost = inventoryDevice({
      id: hostId,
      hostname: 'GRIFFINDOR',
      ip: '192.168.0.9',
      mac: '50:EE:32:98:71:7F',
      classification: 'demo-host',
    });
    const value = await fixture({ devices: [controlPlaneHost] });
    const response = await value.app.inject({
      method: 'POST', url: `/demo-onboarding/devices/${controlPlaneHost.id}/adopt`,
      payload: adoptionPayload(controlPlaneHost),
    });

    expect(response.statusCode).toBe(422);
    expect(response.json().error.code).toBe('DEMO_CONTROL_PLANE_HOST_NOT_ADOPTABLE');
    expect(response.json().error.message).toContain('Use a separate client PC');
    expect(value.replacement()).toBeNull();
    await value.app.close();
  });

  it('rejects records without the certificate-required marker and records with a partial inventory collision', async () => {
    const endpoint = inventoryDevice({
      id: endpointId,
      hostname: 'CLIENT-ONE',
      ip: '192.168.0.21',
      mac: 'AA:BB:CC:DD:EE:01',
      classification: 'endpoint',
    });
    const withoutMarker: Device = {
      ...endpoint,
      attributes: { ...endpoint.attributes, enrollment_state: 'unknown' },
    };
    const markerValue = await fixture({ devices: [withoutMarker] });
    const markerResponse = await markerValue.app.inject({
      method: 'POST', url: `/demo-onboarding/devices/${withoutMarker.id}/adopt`,
      payload: adoptionPayload(withoutMarker),
    });
    expect(markerResponse.statusCode).toBe(422);
    expect(markerResponse.json().error.code).toBe('DEVICE_NOT_ADOPTABLE');
    expect(markerValue.replacement()).toBeNull();
    await markerValue.app.close();

    const collision = inventoryDevice({
      id: hostId,
      hostname: 'OTHER-CLIENT',
      ip: '192.168.0.21',
      mac: 'AA:BB:CC:DD:EE:02',
      classification: 'endpoint',
    });
    const collisionValue = await fixture({ devices: [endpoint, collision] });
    const collisionResponse = await collisionValue.app.inject({
      method: 'POST', url: `/demo-onboarding/devices/${endpoint.id}/adopt`,
      payload: adoptionPayload(endpoint),
    });
    expect(collisionResponse.statusCode).toBe(422);
    expect(collisionResponse.json().error.code).toBe('DEVICE_NOT_ADOPTABLE');
    expect(collisionValue.replacement()).toBeNull();
    await collisionValue.app.close();
  });

  it('requires an MFA-authenticated administrator session', async () => {
    const endpoint = inventoryDevice({
      id: endpointId,
      hostname: 'CLIENT-ONE',
      ip: '192.168.0.21',
      mac: 'AA:BB:CC:DD:EE:01',
      classification: 'endpoint',
    });
    const value = await fixture({
      devices: [endpoint],
      principal: { ...administrator, roles: [] },
    });
    const response = await value.app.inject({
      method: 'POST', url: `/demo-onboarding/devices/${endpoint.id}/adopt`,
      payload: adoptionPayload(endpoint),
    });

    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('ADMIN_SESSION_REQUIRED');
    expect(value.replacement()).toBeNull();
    await value.app.close();
  });

  it('allows an MFA-authenticated security administrator to manage computers', async () => {
    const endpoint = inventoryDevice({
      id: endpointId,
      hostname: 'CLIENT-ONE',
      ip: '192.168.0.21',
      mac: 'AA:BB:CC:DD:EE:01',
      classification: 'endpoint',
    });
    const value = await fixture({
      devices: [endpoint],
      principal: { ...administrator, roles: ['security_admin'] },
    });
    const response = await value.app.inject({
      method: 'POST', url: `/demo-onboarding/devices/${endpoint.id}/adopt`,
      payload: adoptionPayload(endpoint),
    });

    expect(response.statusCode).toBe(200);
    expect(value.replacement()).not.toBeNull();
    await value.app.close();
  });
});
