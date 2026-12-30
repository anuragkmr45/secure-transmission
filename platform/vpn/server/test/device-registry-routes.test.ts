import Fastify from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerRegistryRoutes } from '../src/routes/registry.js';
import type {
  ControlPlaneStore,
  RecordDeviceCertificateGenerationInput,
  ReplaceDeviceInput,
  UpsertDeviceTunnelCredentialInput,
} from '../src/store/types.js';
import type { Device, DeviceCertificateGeneration, DeviceTunnelCredential, Principal } from '../src/types.js';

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
const device: Device = {
  id: '33333333-3333-4333-8333-333333333333',
  external_id: 'managed-laptop-001',
  hostname: 'managed-laptop-001.campus.example',
  serial_number: 'SERIAL-001',
  owner_identity_id: null,
  device_group: 'Managed-Laptops',
  certificate_serial: 'AA11BB22',
  certificate_status: 'valid',
  certificate_not_before: '2026-07-24T00:00:00.000Z',
  certificate_not_after: '2026-10-24T00:00:00.000Z',
  certificate_revoked_at: null,
  posture_state: 'compliant',
  status: 'active',
  attributes: {},
  last_seen_at: now,
  version: 9,
  created_at: now,
  updated_at: now,
};
const tunnelCredential: DeviceTunnelCredential = {
  device_id: device.id,
  certificate_thumbprint_sha256: 'a'.repeat(64),
  public_key_spki_sha256: 'b'.repeat(64),
  status: 'active',
  not_before: device.certificate_not_before,
  not_after: device.certificate_not_after,
  revoked_at: null,
  version: 3,
  created_at: now,
  updated_at: now,
};

const openApps: Array<ReturnType<typeof Fastify>> = [];
afterEach(async () => Promise.all(openApps.splice(0).map((app) => app.close())));

async function fixture(
  initialDevice: Device = device,
  actor: Principal = admin,
  initialCredential: DeviceTunnelCredential | null = tunnelCredential,
) {
  const operations: string[] = [];
  const replaceInputs: ReplaceDeviceInput[] = [];
  const credentialInputs: UpsertDeviceTunnelCredentialInput[] = [];
  const auditInputs: Array<Record<string, unknown>> = [];
  let current = initialDevice;
  let currentCredential = initialCredential;
  let certificateGeneration: DeviceCertificateGeneration | null = initialCredential ? {
    certificate_serial: initialDevice.certificate_serial.toLowerCase(),
    device_id: initialDevice.id,
    certificate_thumbprint_sha256: initialCredential.certificate_thumbprint_sha256,
    public_key_spki_sha256: initialCredential.public_key_spki_sha256,
    status: initialCredential.status,
    not_before: initialCredential.not_before,
    not_after: initialCredential.not_after,
    revoked_at: initialCredential.revoked_at,
    version: 1,
    created_at: now,
    updated_at: now,
  } : null;
  const store = {
    getDevice: async (id: string) => (id === current.id ? current : null),
    replaceDevice: async (id: string, input: ReplaceDeviceInput) => {
      operations.push('replace-device');
      replaceInputs.push(input);
      if (id !== current.id || input.expected_version !== current.version) return null;
      current = {
        ...current,
        ...input,
        version: current.version + 1,
        updated_at: new Date().toISOString(),
      };
      return current;
    },
    getDeviceTunnelCredential: async (id: string) => (id === current.id ? currentCredential : null),
    upsertDeviceTunnelCredential: async (id: string, input: UpsertDeviceTunnelCredentialInput) => {
      operations.push('revoke-credential');
      credentialInputs.push(input);
      if (
        id !== current.id
        || !currentCredential
        || input.expected_version !== currentCredential.version
      ) return null;
      currentCredential = {
        ...currentCredential,
        ...input,
        version: currentCredential.version + 1,
        updated_at: new Date().toISOString(),
      };
      return currentCredential;
    },
    recordDeviceCertificateGeneration: async (
      id: string,
      input: RecordDeviceCertificateGenerationInput,
    ) => {
      operations.push('record-certificate-generation');
      if (id !== current.id) return null;
      if (!certificateGeneration) {
        certificateGeneration = {
          ...input,
          device_id: id,
          version: 1,
          created_at: now,
          updated_at: now,
        };
        return certificateGeneration;
      }
      if (
        certificateGeneration.certificate_serial !== input.certificate_serial
        || certificateGeneration.status !== 'active'
        || input.status === 'active'
        || input.revoked_at === null
        || certificateGeneration.certificate_thumbprint_sha256 !== input.certificate_thumbprint_sha256
        || certificateGeneration.public_key_spki_sha256 !== input.public_key_spki_sha256
      ) return null;
      certificateGeneration = {
        ...certificateGeneration,
        status: input.status,
        revoked_at: input.revoked_at,
        version: certificateGeneration.version + 1,
        updated_at: now,
      };
      return certificateGeneration;
    },
  } as unknown as ControlPlaneStore;
  const audit = {
    mutateForPrincipal: async <T>(
      _actor: Principal,
      input: Record<string, unknown>,
      operation: (transaction: ControlPlaneStore) => Promise<T>,
    ) => {
      auditInputs.push(input);
      return operation(store);
    },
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
    current: () => current,
    operations,
    replaceInputs,
    credentialInputs,
    credential: () => currentCredential,
    certificateGeneration: () => certificateGeneration,
    auditInputs,
  };
}

describe('device registry security-state route updates', () => {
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
  ])('rejects device trust-state updates before mutation with $name', async ({ actor, expectedCode }) => {
    const test = await fixture(device, actor);
    const response = await test.app.inject({
      method: 'PATCH',
      url: `/devices/${device.id}`,
      payload: {
        expected_version: 9,
        status: 'quarantined',
        posture_state: 'noncompliant',
      },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe(expectedCode);
    expect(test.operations).toEqual([]);
  });

  it('hands device quarantine and posture changes to replaceDevice so database revocation triggers terminate tunnels', async () => {
    const test = await fixture();
    const response = await test.app.inject({
      method: 'PATCH',
      url: `/devices/${device.id}`,
      payload: {
        expected_version: 9,
        status: 'quarantined',
        posture_state: 'noncompliant',
      },
    });
    expect(response.statusCode).toBe(200);
    expect(test.operations).toEqual(['replace-device']);
    expect(test.replaceInputs).toHaveLength(1);
    expect(test.replaceInputs[0]).toMatchObject({
      expected_version: 9,
      status: 'quarantined',
      posture_state: 'noncompliant',
      certificate_status: 'valid',
      certificate_revoked_at: null,
    });
    expect(test.current()).toMatchObject({
      status: 'quarantined',
      posture_state: 'noncompliant',
    });
  });

  it('requires the atomic certificate lifecycle endpoint for enrolled certificate revocation', async () => {
    const test = await fixture();
    const revokedAt = '2026-07-25T04:10:00.000Z';
    const response = await test.app.inject({
      method: 'PATCH',
      url: `/devices/${device.id}`,
      payload: {
        expected_version: 9,
        certificate_status: 'revoked',
        certificate_revoked_at: revokedAt,
      },
    });
    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('CERTIFICATE_LIFECYCLE_ENDPOINT_REQUIRED');
    expect(test.operations).toEqual([]);
  });

  it('does not let an ordinary device edit overwrite an enrolled certificate generation', async () => {
    const test = await fixture();
    const response = await test.app.inject({
      method: 'PATCH',
      url: `/devices/${device.id}`,
      payload: {
        expected_version: 9,
        certificate_serial: 'CC33DD44',
        certificate_not_after: '2026-12-24T00:00:00.000Z',
      },
    });
    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('CERTIFICATE_LIFECYCLE_ENDPOINT_REQUIRED');
    expect(test.operations).toEqual([]);
    expect(test.current().certificate_serial).toBe('AA11BB22');
  });

  it('never permits a revoked certificate to be PATCHed back to valid', async () => {
    const revokedAt = '2026-07-25T04:10:00.000Z';
    const revokedDevice: Device = {
      ...device,
      status: 'revoked',
      posture_state: 'noncompliant',
      certificate_status: 'revoked',
      certificate_revoked_at: revokedAt,
    };
    const test = await fixture(revokedDevice);
    const response = await test.app.inject({
      method: 'PATCH',
      url: `/devices/${device.id}`,
      payload: {
        expected_version: 9,
        status: 'active',
        certificate_status: 'valid',
        certificate_revoked_at: null,
      },
    });
    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('CERTIFICATE_REVOCATION_IRREVERSIBLE');
    expect(test.operations).toEqual([]);
    expect(test.current().certificate_status).toBe('revoked');
  });

  it.each([
    { name: 'clear only the revocation timestamp', patch: { certificate_revoked_at: null } },
    { name: 'replace the serial that must remain in the CRL', patch: { certificate_serial: 'CC33DD44' } },
    { name: 'mark the revoked record active', patch: { status: 'active' } },
  ])('does not let an ordinary edit $name', async ({ patch }) => {
    const revokedAt = '2026-07-25T04:10:00.000Z';
    const test = await fixture({
      ...device,
      status: 'revoked',
      posture_state: 'noncompliant',
      certificate_status: 'revoked',
      certificate_revoked_at: revokedAt,
    });
    const response = await test.app.inject({
      method: 'PATCH',
      url: `/devices/${device.id}`,
      payload: { expected_version: 9, ...patch },
    });
    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('CERTIFICATE_REVOCATION_IRREVERSIBLE');
    expect(test.operations).toEqual([]);
  });

  it('allows harmless inventory corrections without changing an immutable revoked certificate', async () => {
    const revokedAt = '2026-07-25T04:10:00.000Z';
    const test = await fixture({
      ...device,
      status: 'revoked',
      posture_state: 'noncompliant',
      certificate_status: 'revoked',
      certificate_revoked_at: revokedAt,
    });
    const response = await test.app.inject({
      method: 'PATCH',
      url: `/devices/${device.id}`,
      payload: { expected_version: 9, hostname: 'corrected-hostname.campus.example' },
    });
    expect(response.statusCode).toBe(200);
    expect(test.operations).toEqual(['replace-device']);
    expect(test.current()).toMatchObject({
      hostname: 'corrected-hostname.campus.example',
      certificate_serial: 'aa11bb22',
      certificate_status: 'revoked',
      certificate_revoked_at: revokedAt,
      status: 'revoked',
    });
  });

  it('atomically revokes the tunnel credential and registry certificate through the admin lifecycle endpoint', async () => {
    const test = await fixture();
    const response = await test.app.inject({
      method: 'POST',
      url: `/devices/${device.id}/revoke`,
      payload: { expected_version: 9, reason: 'administrator_requested' },
    });
    expect(response.statusCode).toBe(200);
    expect(test.operations).toEqual([
      'revoke-credential',
      'record-certificate-generation',
      'replace-device',
    ]);
    expect(test.credentialInputs[0]).toMatchObject({
      certificate_thumbprint_sha256: tunnelCredential.certificate_thumbprint_sha256,
      status: 'revoked',
      expected_version: 3,
    });
    expect(test.credential()).toMatchObject({ status: 'revoked', revoked_at: expect.any(String) });
    expect(test.certificateGeneration()).toMatchObject({
      certificate_serial: 'aa11bb22',
      status: 'revoked',
      revoked_at: expect.any(String),
    });
    expect(test.current()).toMatchObject({
      status: 'revoked',
      posture_state: 'noncompliant',
      certificate_status: 'revoked',
      certificate_revoked_at: expect.any(String),
    });
    expect(response.json()).toMatchObject({
      tunnel_credential_revoked: true,
      crl_entry_created: true,
      re_enrollment_required: true,
    });
    expect(test.auditInputs).toEqual([
      expect.objectContaining({
        action: 'device.security_revoke',
        resource_type: 'device',
        resource_id: device.id,
        details: { reason: 'administrator_requested' },
      }),
    ]);
  });

  it('requires a fresh MFA-backed human session for permanent administrator revocation', async () => {
    const test = await fixture(device, { ...admin, authentication_methods: ['pwd'] });
    const response = await test.app.inject({
      method: 'POST',
      url: `/devices/${device.id}/revoke`,
      payload: { expected_version: 9, reason: 'administrator_requested' },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('MFA_SESSION_REQUIRED');
    expect(test.operations).toEqual([]);
    expect(test.auditInputs).toEqual([]);
  });

  it('refuses to approve or re-revoke an already revoked credential', async () => {
    const revokedAt = '2026-07-25T04:10:00.000Z';
    const revokedDevice: Device = {
      ...device,
      status: 'revoked',
      posture_state: 'noncompliant',
      certificate_status: 'revoked',
      certificate_revoked_at: revokedAt,
    };
    const test = await fixture(revokedDevice, admin, { ...tunnelCredential, status: 'revoked', revoked_at: revokedAt });
    const response = await test.app.inject({
      method: 'POST',
      url: `/devices/${device.id}/revoke`,
      payload: { expected_version: 9, reason: 'administrator_requested' },
    });
    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('CERTIFICATE_ALREADY_REVOKED');
    expect(test.operations).toEqual([]);
  });

  it('rejects malformed revoked certificate state before mutating device records', async () => {
    const test = await fixture();
    const response = await test.app.inject({
      method: 'PATCH',
      url: `/devices/${device.id}`,
      payload: {
        expected_version: 9,
        certificate_status: 'revoked',
      },
    });
    expect(response.statusCode).toBe(422);
    expect(response.json().error.code).toBe('INVALID_CERTIFICATE_STATE');
    expect(test.operations).toEqual([]);
  });

  it('preserves device security state on harmless inventory edits', async () => {
    const test = await fixture();
    const response = await test.app.inject({
      method: 'PATCH',
      url: `/devices/${device.id}`,
      payload: {
        expected_version: 9,
        hostname: 'renamed-managed-laptop.campus.example',
      },
    });
    expect(response.statusCode).toBe(200);
    expect(test.operations).toEqual(['replace-device']);
    expect(test.replaceInputs[0]).toMatchObject({
      hostname: 'renamed-managed-laptop.campus.example',
      certificate_serial: 'aa11bb22',
      status: 'active',
      posture_state: 'compliant',
      certificate_status: 'valid',
      certificate_revoked_at: null,
    });
  });

  it('persists certificate serials in canonical comparison form', async () => {
    const test = await fixture();
    const response = await test.app.inject({
      method: 'PATCH',
      url: `/devices/${device.id}`,
      payload: {
        expected_version: 9,
        certificate_serial: '00:AA-11:BB-22',
      },
    });
    expect(response.statusCode).toBe(200);
    expect(test.replaceInputs[0]?.certificate_serial).toBe('aa11bb22');
    expect(test.current().certificate_serial).toBe('aa11bb22');
  });
});
