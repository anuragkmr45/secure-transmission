import Fastify, { type FastifyRequest } from 'fastify';
import { describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import type { AppConfig } from '../src/config.js';
import { verifyDeviceUninstallKey } from '../src/domain/device-installation-release.js';
import { parseIpv4Cidr } from '../src/domain/ipv4-cidr.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerDemoOnboardingRoutes } from '../src/routes/demo-onboarding.js';
import type {
  ControlPlaneStore,
  CreateDemoDeviceInstallationReleaseInput,
  CreateDeviceUninstallCredentialInput,
  RotateDeviceUninstallCredentialInput,
} from '../src/store/types.js';
import type {
  DemoDeviceInstallationRelease,
  Device,
  DeviceUninstallCredential,
  Principal,
} from '../src/types.js';

const deviceId = '11111111-1111-4111-8111-111111111111';
const administratorId = '22222222-2222-4222-8222-222222222222';

const device: Device = {
  id: deviceId,
  external_id: 'lan-aabbccddeefe',
  hostname: 'DEMO-PC-01',
  serial_number: null,
  owner_identity_id: null,
  device_group: 'demo-onboarding',
  certificate_serial: 'aabbccddeefe',
  certificate_status: 'valid',
  certificate_not_before: new Date(Date.now() - 60_000).toISOString(),
  certificate_not_after: new Date(Date.now() + 86_400_000).toISOString(),
  certificate_revoked_at: null,
  posture_state: 'compliant',
  status: 'active',
  attributes: {
    onboarding_workflow: 'lan-demo',
    ipv4_address: '192.168.50.20',
    mac_address: 'aa:bb:cc:dd:ee:fe',
  },
  last_seen_at: null,
  version: 2,
  created_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
};

const principal: Principal = {
  auth_type: 'session',
  id: administratorId,
  subject: administratorId,
  roles: ['admin'],
  permissions: [],
  session_id: '33333333-3333-4333-8333-333333333333',
  authentication_methods: ['pwd', 'totp'],
  mfa_authenticated_at: new Date().toISOString(),
};

function config(): AppConfig {
  return {
    env: 'test', host: '127.0.0.1', port: 3000, logLevel: 'silent',
    demoBootstrapEnabled: true,
    demoLanCidr: parseIpv4Cidr('192.168.50.0/24'),
    trustProxy: false, cookieSecure: false, sessionTtlSeconds: 600,
    sessionSecret: 'device-release-session-secret-at-least-32-bytes',
    fieldEncryptionKey: 'device-release-field-key-at-least-32-bytes',
    migrationsDir: '', publicBaseUrl: new URL('http://localhost:3000'),
    policySigning: null, releaseArtifactSigning: { format: 'legacy' },
    deviceCertificateBootstrapAuthorization: {
      hmacSecret: 'device-release-bootstrap-secret-at-least-32-bytes',
      maximumLifetimeSeconds: 86_400,
    },
    database: { max: 1, ssl: false, connectionString: 'postgres://unused' },
  };
}

describe('device release administration', () => {
  it('rotates a display-once key and emits only its device-bound verifier in commissioning JSON', async () => {
    let credential: DeviceUninstallCredential | null = null;
    let releaseSequence = 0;
    let currentDevice = { ...device, attributes: { ...device.attributes } };
    const auditInputs: unknown[] = [];
    const credentialFrom = (
      input: CreateDeviceUninstallCredentialInput,
      version: number,
    ): DeviceUninstallCredential => ({
      device_id: input.device_id,
      verifier_format: input.verifier_format,
      verifier_iterations: input.verifier_iterations,
      verifier_salt_base64url: input.verifier_salt_base64url,
      verifier_base64url: input.verifier_base64url,
      version,
      generated_by: input.generated_by,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    });
    const store = {
      getDevice: async () => currentDevice,
      getDeviceUninstallCredential: async () => credential,
      createDeviceUninstallCredential: async (input: CreateDeviceUninstallCredentialInput) => {
        if (credential) return null;
        credential = credentialFrom(input, 1);
        return credential;
      },
      rotateDeviceUninstallCredential: async (input: RotateDeviceUninstallCredentialInput) => {
        if (!credential || credential.version !== input.expected_version) return null;
        credential = credentialFrom(input, input.expected_version + 1);
        return credential;
      },
      createDemoDeviceInstallationRelease: async (input: CreateDemoDeviceInstallationReleaseInput) => {
        releaseSequence += 1;
        return {
          id: `${releaseSequence}0000000-0000-4000-8000-000000000000`,
          ...input,
          created_at: new Date().toISOString(),
        } satisfies DemoDeviceInstallationRelease;
      },
    } as unknown as ControlPlaneStore;
    const audit = {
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
      authenticate: async (request: FastifyRequest) => { request.principal = principal; },
    } as unknown as AuthGuard;
    const app = Fastify({ logger: false });
    app.setErrorHandler((error, _request, reply) => {
      if (error instanceof DomainError) {
        return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
      }
      return reply.code(500).send({ error: { code: 'INTERNAL_ERROR' } });
    });
    await registerDemoOnboardingRoutes(app, { config: config(), store, audit, guard });

    for (const expectedVersion of [1, 2]) {
      const response = await app.inject({
        method: 'POST',
        url: `/demo-onboarding/devices/${deviceId}/release`,
        payload: {},
      });
      expect(response.statusCode).toBe(200);
      expect(response.headers['cache-control']).toBe('no-store, max-age=0');
      const body = response.json();
      expect(body.uninstall_key).toMatch(/^\d{6}$/u);
      expect(body.uninstall_key_version).toBe(expectedVersion);
      expect(body.client_commissioning).toMatchObject({
        kind: 'secure-transmission.local-windows-device-bootstrap.v2',
        release_id: `${expectedVersion}0000000-0000-4000-8000-000000000000`,
        device_id: deviceId,
        device_binding: {
          device_id: deviceId,
          hostname: 'demo-pc-01',
          ipv4_address: '192.168.50.20',
          mac_address: 'AA:BB:CC:DD:EE:FE',
        },
        uninstall_key_verifier: {
          format: 'pbkdf2-sha256.v1',
          iterations: 310_000,
          device_id: deviceId,
          version: expectedVersion,
        },
      });
      expect(verifyDeviceUninstallKey(body.uninstall_key, body.client_commissioning.uninstall_key_verifier)).toBe(true);
      expect(JSON.stringify(body.client_commissioning)).not.toContain(body.uninstall_key);
    }
    expect(JSON.stringify(auditInputs)).not.toMatch(/"uninstall_key"\s*:/u);

    currentDevice = {
      ...currentDevice,
      attributes: { ...currentDevice.attributes, mac_address: '00:00:00:00:00:00' },
    };
    const invalidBinding = await app.inject({
      method: 'POST',
      url: `/demo-onboarding/devices/${deviceId}/release`,
      payload: {},
    });
    expect(invalidBinding.statusCode).toBe(422);
    expect(invalidBinding.json().error.code).toBe('DEVICE_INSTALLATION_BINDING_INVALID');
    expect((credential as DeviceUninstallCredential | null)?.version).toBe(2);
    expect(releaseSequence).toBe(2);
    await app.close();
  });
});
