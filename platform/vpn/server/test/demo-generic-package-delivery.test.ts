import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import cookie from '@fastify/cookie';
import Fastify, { type FastifyRequest } from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import type { AppConfig } from '../src/config.js';
import { parseIpv4Cidr } from '../src/domain/ipv4-cidr.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerDemoOnboardingRoutes } from '../src/routes/demo-onboarding.js';
import type { ControlPlaneStore, UpsertDemoGenericClientPackageInput } from '../src/store/types.js';
import type {
  DemoClientPackage,
  DemoDeviceInstallationRelease,
  DemoGenericClientPackage,
  DemoOnboardingSession,
  Device,
  DeviceUninstallCredential,
  Principal,
} from '../src/types.js';

const cleanup: string[] = [];
const deviceId = '11111111-1111-4111-8111-111111111111';
const identityId = '22222222-2222-4222-8222-222222222222';
const adminId = '33333333-3333-4333-8333-333333333333';
const releaseId = '77777777-7777-4777-8777-777777777777';
const genericReleaseLabel = '0.1.44-generic-20260803T201703Z';
const genericReleaseDirectory = `windows-client-${genericReleaseLabel}`;
const genericRelativePath = `${genericReleaseDirectory}/installer/SecureTransmission.Client.Installer.msi`;
const publisherSha256 = 'D83D49BF808BE89D8E8EE2C8A9749346022C30709641BE20AEA665CE4CB1D890';

afterEach(async () => {
  await Promise.all(cleanup.splice(0).map((path) => rm(path, { recursive: true, force: true })));
});

function userPrincipal(overrides: Partial<Principal> = {}): Principal {
  return {
    auth_type: 'session',
    id: identityId,
    subject: identityId,
    roles: [],
    permissions: [],
    session_id: '44444444-4444-4444-8444-444444444444',
    authentication_methods: ['pwd', 'totp'],
    authenticated_at: new Date().toISOString(),
    mfa_authenticated_at: new Date().toISOString(),
    admin_device_id: deviceId,
    ...overrides,
  };
}

function adminPrincipal(): Principal {
  return userPrincipal({ id: adminId, subject: adminId, roles: ['admin'] });
}

async function fixture(options: {
  principal: Principal;
  personalized?: boolean;
  generic?: boolean;
}) {
  const parent = await mkdtemp(join(tmpdir(), 'secure-transmission-generic-package-'));
  cleanup.push(parent);
  const packageRoot = join(parent, 'packages');
  const genericRoot = join(packageRoot, genericReleaseDirectory);
  await Promise.all([
    mkdir(join(genericRoot, 'installer'), { recursive: true }),
    mkdir(join(genericRoot, 'metadata'), { recursive: true }),
    mkdir(join(packageRoot, 'releases'), { recursive: true }),
  ]);
  const genericBytes = Buffer.from('generic Windows client test fixture');
  const personalizedBytes = Buffer.from('personalized Stage-1 client test fixture');
  const preEnrollmentBytes = Buffer.from(JSON.stringify({
    schemaVersion: 1,
    kind: 'secure-transmission.windows-client.generic-pre-enrollment.v1',
    commissioningAssuranceMode: 'demoLocalCaHardwareKey',
    preEnrollmentNetworkPolicy: {
      controlEndpoints: [{ role: 'deviceEnrollment' }],
      bootstrapDnsEndpoints: ['192.168.50.1'],
      applicationPaths: [{ role: 'clientService' }],
    },
    commissionedConfigurationTemplate: {
      schemaVersion: 1,
      networkPolicy: {
        tunnelGatewayEndpoints: [{ gatewayId: 'demo-gateway-1' }],
        controlEndpoints: [{ role: 'tunnelAdmission' }],
        bootstrapDnsEndpoints: [{ address: '192.168.50.1' }],
        applicationPaths: [{ role: 'clientService' }],
        protectedNetworks: ['10.80.0.0/24'],
        protectedDnsServers: ['10.80.0.53'],
      },
      executableInventory: [{ role: 'clientService' }],
    },
  }));
  const compiledPayloadSetSha256 = 'c'.repeat(64);
  const releaseVerificationBytes = Buffer.from(JSON.stringify({
    kind: 'secure-transmission.windows-client.release-verification.v1',
    product_version: '0.1.44',
    compiled_payload_set_sha256: compiledPayloadSetSha256,
    generic_pre_enrollment: true,
    commissioning_assurance_mode: 'demoLocalCaHardwareKey',
    msi_administrative_extraction: 'pass',
    forbidden_openvpn_dns_placeholder_or_secret_payloads: 0,
    authenticode: [{
      path: 'SecureTransmission.Client.Installer.msi',
      status: 'Valid',
      signer_sha256: publisherSha256,
      file_sha256: createHash('sha256').update(genericBytes).digest('hex'),
    }],
  }));
  const activationHelperBytes = Buffer.from('signed generic activation helper');
  const installerEvidenceBytes = Buffer.from('{"kind":"installer-evidence"}');
  const signingCertificateBytes = Buffer.from('public signing certificate');
  const artifact = (path: string, bytes: Buffer) => ({
    path,
    sha256: createHash('sha256').update(bytes).digest('hex'),
    bytes: bytes.length,
  });
  const manifestBytes = Buffer.from(JSON.stringify({
    kind: 'secure-transmission.windows-client.release.v2',
    product_version: '0.1.44',
    release_label: genericReleaseLabel,
    compiled_payload_set_sha256: compiledPayloadSetSha256,
    generic_pre_enrollment: true,
    commissioning_assurance_mode: 'demoLocalCaHardwareKey',
    helper_performs_tpm_enrollment: true,
    service_start_suppressed_in_msi: false,
    local_dev_publisher_sha256: publisherSha256,
    artifacts: [
      artifact('installer\\SecureTransmission.Client.Installer.msi', genericBytes),
      artifact('metadata\\pre-enrollment.json', preEnrollmentBytes),
      artifact('metadata\\release-verification.json', releaseVerificationBytes),
      artifact('metadata\\Activate-GenericWindowsClient.ps1', activationHelperBytes),
      artifact('metadata\\installer-evidence.json', installerEvidenceBytes),
      artifact('metadata\\local-dev-code-signing.cer', signingCertificateBytes),
    ],
  }));
  await Promise.all([
    writeFile(join(genericRoot, 'installer', 'SecureTransmission.Client.Installer.msi'), genericBytes),
    writeFile(join(genericRoot, 'metadata', 'pre-enrollment.json'), preEnrollmentBytes),
    writeFile(join(genericRoot, 'metadata', 'release-verification.json'), releaseVerificationBytes),
    writeFile(join(genericRoot, 'metadata', 'Activate-GenericWindowsClient.ps1'), activationHelperBytes),
    writeFile(join(genericRoot, 'metadata', 'installer-evidence.json'), installerEvidenceBytes),
    writeFile(join(genericRoot, 'metadata', 'local-dev-code-signing.cer'), signingCertificateBytes),
    writeFile(join(genericRoot, 'release-manifest.json'), manifestBytes),
    writeFile(join(packageRoot, 'releases', 'device-a.zip'), personalizedBytes),
  ]);

  const registeredAt = new Date().toISOString();
  let genericPackage: DemoGenericClientPackage | null = options.generic === false ? null : {
    filename: 'SecureTransmission.Client.Installer.msi',
    relative_path: genericRelativePath,
    sha256: createHash('sha256').update(genericBytes).digest('hex'),
    size_bytes: genericBytes.length,
    registered_by: adminId,
    registered_at: registeredAt,
  };
  const personalizedPackage: DemoClientPackage | null = options.personalized ? {
    device_id: deviceId,
    release_id: releaseId,
    binding_sha256: '285a7125f1876d3a0125d609af4af8582396ecb95dc48d5db2ea8f7e42cfeb09',
    uninstall_credential_version: 1,
    filename: 'device-a.zip',
    relative_path: 'releases/device-a.zip',
    sha256: createHash('sha256').update(personalizedBytes).digest('hex'),
    size_bytes: personalizedBytes.length,
    registered_by: adminId,
    registered_at: registeredAt,
  } : null;
  const device: Device = {
    id: deviceId,
    external_id: 'generic-package-device',
    hostname: 'generic-package-device.test',
    serial_number: null,
    owner_identity_id: null,
    device_group: 'demo-onboarding',
    certificate_serial: 'aabbccddeeff0011',
    certificate_status: 'valid',
    certificate_not_before: new Date(Date.now() - 60_000).toISOString(),
    certificate_not_after: new Date(Date.now() + 86_400_000).toISOString(),
    certificate_revoked_at: null,
    posture_state: 'compliant',
    status: 'active',
    attributes: {
      onboarding_workflow: 'lan-demo',
      ipv4_address: '192.168.50.20',
      mac_address: 'AA:BB:CC:DD:EE:FE',
    },
    last_seen_at: null,
    version: 1,
    created_at: registeredAt,
    updated_at: registeredAt,
  };
  const onboarding: DemoOnboardingSession = {
    id: '55555555-5555-4555-8555-555555555555',
    activation_code_id: '66666666-6666-4666-8666-666666666666',
    device_id: deviceId,
    identity_id: identityId,
    source_ip: '192.168.50.20',
    state: 'authenticated',
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    created_at: registeredAt,
    updated_at: registeredAt,
  };
  const auditEvents: unknown[] = [];
  const release: DemoDeviceInstallationRelease = {
    id: releaseId,
    device_id: deviceId,
    binding_sha256: '285a7125f1876d3a0125d609af4af8582396ecb95dc48d5db2ea8f7e42cfeb09',
    uninstall_credential_version: 1,
    bootstrap_expires_at: new Date(Date.now() + 60_000).toISOString(),
    generated_by: adminId,
    created_at: registeredAt,
  };
  const uninstallCredential: DeviceUninstallCredential = {
    device_id: deviceId,
    verifier_format: 'pbkdf2-sha256.v1',
    verifier_iterations: 310_000,
    verifier_salt_base64url: 'A'.repeat(22),
    verifier_base64url: 'B'.repeat(43),
    version: 1,
    generated_by: adminId,
    created_at: registeredAt,
    updated_at: registeredAt,
  };
  const store = {
    getDevice: async () => device,
    findDemoOnboardingSessionByTokenHash: async () => onboarding,
    getDemoClientPackage: async () => personalizedPackage,
    getLatestDemoDeviceInstallationRelease: async () => release,
    getDeviceUninstallCredential: async () => uninstallCredential,
    getDemoGenericClientPackage: async () => genericPackage,
    upsertDemoGenericClientPackage: async (input: UpsertDemoGenericClientPackageInput) => {
      genericPackage = { ...input, registered_at: new Date().toISOString() };
      return genericPackage;
    },
  } as unknown as ControlPlaneStore;
  const audit = {
    mutateForPrincipal: async <T>(
      _principal: Principal,
      input: unknown,
      operation: (transaction: ControlPlaneStore) => Promise<T>,
    ) => {
      auditEvents.push(input);
      return operation(store);
    },
    snapshotForPrincipal: async <T>(
      _principal: Principal,
      input: unknown,
      operation: (transaction: ControlPlaneStore) => Promise<T>,
    ) => {
      auditEvents.push(input);
      return operation(store);
    },
    recordForPrincipal: async (_principal: Principal, input: unknown) => { auditEvents.push(input); },
  } as unknown as AuditService;
  const guard = {
    authenticate: async (request: FastifyRequest) => { request.principal = options.principal; },
  } as unknown as AuthGuard;
  const config = {
    env: 'test',
    demoBootstrapEnabled: true,
    demoLanCidr: parseIpv4Cidr('192.168.50.0/24'),
    demoClientDownloadRoot: packageRoot,
    cookieSecure: false,
    sessionSecret: 'generic-package-session-secret-at-least-32-bytes',
  } as AppConfig;
  const app = Fastify({ logger: false });
  await app.register(cookie);
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DomainError) {
      return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
    }
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR', message: 'Internal server error' } });
  });
  await registerDemoOnboardingRoutes(app, { config, store, audit, guard });
  return {
    app,
    auditEvents,
    genericBytes,
    personalizedBytes,
    genericRoot,
    packageRoot,
    getGeneric: () => genericPackage,
  };
}

describe('generic Windows package registration and gated delivery', () => {
  it('registers one existing generic artifact with server-computed integrity metadata and no bearer material', async () => {
    const value = await fixture({ principal: adminPrincipal(), generic: false });
    const response = await value.app.inject({
      method: 'PUT',
      url: '/demo-onboarding/generic-package',
      payload: { relative_path: genericRelativePath },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      filename: 'SecureTransmission.Client.Installer.msi',
      relative_path: genericRelativePath,
      sha256: createHash('sha256').update(value.genericBytes).digest('hex'),
      size_bytes: value.genericBytes.length,
      registered_by: adminId,
    });
    expect(response.json()).not.toHaveProperty('device_id');
    expect(value.getGeneric()).not.toBeNull();
    const status = await value.app.inject({ method: 'GET', url: '/demo-onboarding/generic-package' });
    expect(status.statusCode).toBe(200);
    expect(status.json()).toMatchObject({
      registered: true,
      package: { filename: 'SecureTransmission.Client.Installer.msi', sha256: response.json().sha256 },
    });
    const serializedAudit = JSON.stringify(value.auditEvents);
    expect(serializedAudit).toContain('demo.onboarding.generic_package.register');
    expect(serializedAudit).toContain('generic_windows');
    expect(serializedAudit).not.toContain('activation');
    expect(serializedAudit).not.toContain('bootstrap');
    await value.app.close();
  });

  it('refuses generic fallback delivery when the exact device package is absent', async () => {
    const accepted = await fixture({ principal: userPrincipal(), personalized: false });
    const response = await accepted.app.inject({
      method: 'GET',
      url: '/access/download',
      remoteAddress: '192.168.50.20',
      headers: { cookie: 'st_onboarding=opaque-onboarding; st_session=opaque-session' },
    });
    expect(response.statusCode).toBe(404);
    expect(response.json().error.code).toBe('DEVICE_PACKAGE_NOT_READY');
    expect(response.headers['x-client-package-scope']).toBeUndefined();
    expect(JSON.stringify(accepted.auditEvents)).not.toContain('st_activate_');
    await accepted.app.close();

    const noTotp = await fixture({
      principal: userPrincipal({ authentication_methods: ['pwd'], mfa_authenticated_at: null }),
    });
    const deniedMfa = await noTotp.app.inject({
      method: 'GET', url: '/access/download', remoteAddress: '192.168.50.20',
      headers: { cookie: 'st_onboarding=opaque-onboarding; st_session=opaque-session' },
    });
    expect(deniedMfa.statusCode).toBe(401);
    expect(deniedMfa.json().error.code).toBe('USER_SESSION_REQUIRED');
    await noTotp.app.close();

    const wrongDevice = await fixture({
      principal: userPrincipal({ admin_device_id: '77777777-7777-4777-8777-777777777777' }),
    });
    const deniedDevice = await wrongDevice.app.inject({
      method: 'GET', url: '/access/download', remoteAddress: '192.168.50.20',
      headers: { cookie: 'st_onboarding=opaque-onboarding; st_session=opaque-session' },
    });
    expect(deniedDevice.statusCode).toBe(403);
    expect(deniedDevice.json().error.code).toBe('DOWNLOAD_DEVICE_BINDING_REJECTED');
    await wrongDevice.app.close();
  });

  it('keeps a registered per-device Stage-1 package authoritative over the generic fallback', async () => {
    const value = await fixture({ principal: userPrincipal(), personalized: true });
    const response = await value.app.inject({
      method: 'GET',
      url: '/access/download',
      remoteAddress: '192.168.50.20',
      headers: { cookie: 'st_onboarding=opaque-onboarding; st_session=opaque-session' },
    });
    expect(response.statusCode).toBe(200);
    expect(response.headers['x-client-package-scope']).toBe('device');
    expect(response.headers['cache-control']).toBe('private, no-store, max-age=0');
    expect(response.headers.pragma).toBe('no-cache');
    expect(response.rawPayload).toEqual(value.personalizedBytes);
    await value.app.close();
  });

  it('rejects an MSI whose companion release manifest is not a generic pre-enrollment build', async () => {
    const value = await fixture({ principal: adminPrincipal(), generic: false });
    const manifestPath = join(value.genericRoot, 'release-manifest.json');
    const manifest = JSON.parse(await readFile(manifestPath, 'utf8')) as Record<string, unknown>;
    manifest.generic_pre_enrollment = false;
    await writeFile(manifestPath, JSON.stringify(manifest));

    const response = await value.app.inject({
      method: 'PUT',
      url: '/demo-onboarding/generic-package',
      payload: { relative_path: genericRelativePath },
    });

    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('GENERIC_PACKAGE_PROVENANCE_REJECTED');
    expect(value.getGeneric()).toBeNull();
    await value.app.close();
  });

  it('rejects a generic release whose commissioned assurance metadata is ambiguous or mismatched', async () => {
    const value = await fixture({ principal: adminPrincipal(), generic: false });
    const manifestPath = join(value.genericRoot, 'release-manifest.json');
    const manifest = JSON.parse(await readFile(manifestPath, 'utf8')) as Record<string, unknown>;
    manifest.commissioning_assurance_mode = 'raVerified';
    manifest.expected_ra_verifier_key_id = 'different-ra-key';
    await writeFile(manifestPath, JSON.stringify(manifest));

    const response = await value.app.inject({
      method: 'PUT',
      url: '/demo-onboarding/generic-package',
      payload: { relative_path: genericRelativePath },
    });

    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('GENERIC_PACKAGE_PROVENANCE_REJECTED');
    expect(value.getGeneric()).toBeNull();
    await value.app.close();
  });

  it('rejects a hash-consistent generic release whose commissioned DNS list is an object', async () => {
    const value = await fixture({ principal: adminPrincipal(), generic: false });
    const preEnrollmentPath = join(value.genericRoot, 'metadata', 'pre-enrollment.json');
    const preEnrollment = JSON.parse(
      await readFile(preEnrollmentPath, 'utf8'),
    ) as Record<string, any>;
    preEnrollment.commissionedConfigurationTemplate.networkPolicy.bootstrapDnsEndpoints = {
      address: '192.168.50.1',
    };
    const encoded = Buffer.from(JSON.stringify(preEnrollment));
    await writeFile(preEnrollmentPath, encoded);

    const manifestPath = join(value.genericRoot, 'release-manifest.json');
    const manifest = JSON.parse(await readFile(manifestPath, 'utf8')) as Record<string, any>;
    const artifact = manifest.artifacts.find(
      (item: Record<string, unknown>) =>
        item.path === 'metadata\\pre-enrollment.json',
    );
    artifact.sha256 = createHash('sha256').update(encoded).digest('hex');
    artifact.bytes = encoded.length;
    await writeFile(manifestPath, JSON.stringify(manifest));

    const response = await value.app.inject({
      method: 'PUT',
      url: '/demo-onboarding/generic-package',
      payload: { relative_path: genericRelativePath },
    });

    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('GENERIC_PACKAGE_PROVENANCE_REJECTED');
    expect(value.getGeneric()).toBeNull();
    await value.app.close();
  });

  it('rejects a personalized ZIP and an unmanifested lookalike MSI as the fleet fallback', async () => {
    const value = await fixture({ principal: adminPrincipal(), generic: false });
    const personalized = await value.app.inject({
      method: 'PUT',
      url: '/demo-onboarding/generic-package',
      payload: { relative_path: 'releases/device-a.zip' },
    });
    expect(personalized.statusCode).toBe(409);
    expect(personalized.json().error.code).toBe('GENERIC_PACKAGE_PROVENANCE_REJECTED');

    const lookalikeDirectory = join(
      value.packageRoot,
      'windows-client-9.9.9-generic-20260803T235959Z',
      'installer',
    );
    await mkdir(lookalikeDirectory, { recursive: true });
    await writeFile(
      join(lookalikeDirectory, 'SecureTransmission.Client.Installer.msi'),
      value.genericBytes,
    );
    const lookalike = await value.app.inject({
      method: 'PUT',
      url: '/demo-onboarding/generic-package',
      payload: {
        relative_path: 'windows-client-9.9.9-generic-20260803T235959Z/installer/SecureTransmission.Client.Installer.msi',
      },
    });
    expect(lookalike.statusCode).toBe(409);
    expect(lookalike.json().error.code).toBe('GENERIC_PACKAGE_PROVENANCE_REJECTED');
    expect(value.getGeneric()).toBeNull();
    await value.app.close();
  });
});
