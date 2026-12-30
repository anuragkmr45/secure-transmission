import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import cookie from '@fastify/cookie';
import Fastify, { type FastifyRequest } from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import type { AppConfig } from '../src/config.js';
import { createDeviceBinding } from '../src/domain/device-installation-release.js';
import { parseIpv4Cidr } from '../src/domain/ipv4-cidr.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerDemoOnboardingRoutes } from '../src/routes/demo-onboarding.js';
import type {
  ControlPlaneStore,
  UpsertDemoClientPackageInput,
} from '../src/store/types.js';
import type {
  DemoClientPackage,
  DemoDeviceInstallationRelease,
  DemoOnboardingSession,
  Device,
  DeviceUninstallCredential,
  Principal,
} from '../src/types.js';

const cleanup: string[] = [];
const deviceAId = '11111111-1111-4111-8111-111111111111';
const deviceBId = '88888888-8888-4888-8888-888888888888';
const releaseAId = '22222222-2222-4222-8222-222222222222';
const releaseBId = '99999999-9999-4999-8999-999999999999';
const administratorId = '33333333-3333-4333-8333-333333333333';
const userId = '44444444-4444-4444-8444-444444444444';

afterEach(async () => {
  await Promise.all(cleanup.splice(0).map((path) => rm(path, { recursive: true, force: true })));
});

function device(id: string, suffix: 'a' | 'b'): Device {
  const now = new Date();
  return {
    id,
    external_id: `device-${suffix}`,
    hostname: `device-${suffix}.test`,
    serial_number: null,
    owner_identity_id: null,
    device_group: 'demo-onboarding',
    certificate_serial: suffix === 'a' ? 'aa11' : 'bb22',
    certificate_status: 'valid',
    certificate_not_before: new Date(now.getTime() - 60_000).toISOString(),
    certificate_not_after: new Date(now.getTime() + 86_400_000).toISOString(),
    certificate_revoked_at: null,
    posture_state: 'compliant',
    status: 'active',
    attributes: {
      onboarding_workflow: 'lan-demo',
      ipv4_address: suffix === 'a' ? '192.168.50.20' : '192.168.50.21',
      mac_address: suffix === 'a' ? 'AA:BB:CC:DD:EE:10' : 'AA:BB:CC:DD:EE:12',
    },
    last_seen_at: null,
    version: 4,
    created_at: now.toISOString(),
    updated_at: now.toISOString(),
  };
}

function credential(value: Device, version: number): DeviceUninstallCredential {
  const now = new Date().toISOString();
  return {
    device_id: value.id,
    verifier_format: 'pbkdf2-sha256.v1',
    verifier_iterations: 310_000,
    verifier_salt_base64url: version === 1 ? 'A'.repeat(22) : 'C'.repeat(22),
    verifier_base64url: version === 1 ? 'B'.repeat(43) : 'D'.repeat(43),
    version,
    generated_by: administratorId,
    created_at: now,
    updated_at: now,
  };
}

function release(
  value: Device,
  id: string,
  version: number,
  expiresAt = new Date(Date.now() + 60_000).toISOString(),
): DemoDeviceInstallationRelease {
  return {
    id,
    device_id: value.id,
    binding_sha256: createDeviceBinding(value).digest_sha256,
    uninstall_credential_version: version,
    bootstrap_expires_at: expiresAt,
    generated_by: administratorId,
    created_at: new Date().toISOString(),
  };
}

function artifact(path: string, bytes: Buffer) {
  return {
    path,
    sha256: createHash('sha256').update(bytes).digest('hex'),
    bytes: bytes.length,
  };
}

function personalizedArchive(
  value: Device,
  currentRelease: DemoDeviceInstallationRelease,
  currentCredential: DeviceUninstallCredential,
  packageUpgradeCode = value.id.toUpperCase(),
): Buffer {
  const binding = createDeviceBinding(value);
  const bindingBytes = Buffer.from(JSON.stringify({
    schemaVersion: 1,
    kind: 'secure-transmission.windows-client.device-install-binding.v1',
    deviceId: value.id,
    hostname: binding.hostname,
    ipv4Address: binding.ipv4_address,
    macAddress: binding.mac_address,
    digestSha256: binding.digest_sha256,
  }));
  const uninstallBytes = Buffer.from(JSON.stringify({
    schemaVersion: 1,
    kind: 'secure-transmission.windows-client.uninstall-authorization.v1',
    deviceId: value.id,
    format: currentCredential.verifier_format,
    iterations: currentCredential.verifier_iterations,
    saltBase64Url: currentCredential.verifier_salt_base64url,
    verifierBase64Url: currentCredential.verifier_base64url,
    version: currentCredential.version,
  }));
  const verificationBytes = Buffer.from(JSON.stringify({
    kind: 'secure-transmission.windows-client.release-verification.v1',
    generic_pre_enrollment: false,
    release_id: currentRelease.id,
    device_id: value.id,
    package_upgrade_code: packageUpgradeCode,
    device_binding_digest_sha256: binding.digest_sha256,
    uninstall_key_version: currentCredential.version,
    bootstrap_expires_at: currentRelease.bootstrap_expires_at,
  }));
  const manifestBytes = Buffer.from(JSON.stringify({
    kind: 'secure-transmission.windows-client.release.v2',
    generic_pre_enrollment: false,
    release_id: currentRelease.id,
    commissioned_device_id: value.id,
    commissioned_device_dns_name: binding.hostname,
    device_binding_digest_sha256: binding.digest_sha256,
    uninstall_key_version: currentCredential.version,
    bootstrap_expires_at: currentRelease.bootstrap_expires_at,
    artifacts: [
      artifact('metadata/device-install-binding.json', bindingBytes),
      artifact('metadata/uninstall-authorization.json', uninstallBytes),
      artifact('metadata/release-verification.json', verificationBytes),
    ],
  }));
  const prefix = 'windows-client-test/';
  return storedZip([
    [`${prefix}release-manifest.json`, manifestBytes],
    [`${prefix}metadata/device-install-binding.json`, bindingBytes],
    [`${prefix}metadata/uninstall-authorization.json`, uninstallBytes],
    [`${prefix}metadata/release-verification.json`, verificationBytes],
  ]);
}

function storedZip(files: Array<[string, Buffer]>): Buffer {
  const local: Buffer[] = [];
  const central: Buffer[] = [];
  let localOffset = 0;
  for (const [name, bytes] of files) {
    const nameBytes = Buffer.from(name, 'ascii');
    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt32LE(0, 14);
    localHeader.writeUInt32LE(bytes.length, 18);
    localHeader.writeUInt32LE(bytes.length, 22);
    localHeader.writeUInt16LE(nameBytes.length, 26);
    local.push(localHeader, nameBytes, bytes);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt32LE(0, 16);
    centralHeader.writeUInt32LE(bytes.length, 20);
    centralHeader.writeUInt32LE(bytes.length, 24);
    centralHeader.writeUInt16LE(nameBytes.length, 28);
    centralHeader.writeUInt32LE(localOffset, 42);
    central.push(centralHeader, nameBytes);
    localOffset += localHeader.length + nameBytes.length + bytes.length;
  }
  const centralBytes = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(centralBytes.length, 12);
  end.writeUInt32LE(localOffset, 16);
  return Buffer.concat([...local, centralBytes, end]);
}

function config(packageRoot: string): AppConfig {
  return {
    env: 'test', host: '127.0.0.1', port: 3000, logLevel: 'silent',
    demoBootstrapEnabled: true,
    demoLanCidr: parseIpv4Cidr('192.168.50.0/24'),
    demoClientDownloadRoot: packageRoot,
    trustProxy: false, cookieSecure: false, sessionTtlSeconds: 600,
    sessionSecret: 'device-package-session-secret-at-least-32-bytes',
    fieldEncryptionKey: 'device-package-field-key-at-least-32-bytes',
    migrationsDir: '', publicBaseUrl: new URL('http://localhost:3000'),
    policySigning: null, releaseArtifactSigning: { format: 'legacy' },
    deviceCertificateBootstrapAuthorization: {
      hmacSecret: 'device-package-bootstrap-secret-at-least-32-bytes',
      maximumLifetimeSeconds: 86_400,
    },
    database: { max: 1, ssl: false, connectionString: 'postgres://unused' },
  };
}

async function fixture(options: {
  currentDevice?: Device;
  currentRelease?: DemoDeviceInstallationRelease;
  currentCredential?: DeviceUninstallCredential;
  archiveDevice?: Device;
  archiveRelease?: DemoDeviceInstallationRelease;
  archiveCredential?: DeviceUninstallCredential;
  archivePackageUpgradeCode?: string;
}) {
  const root = await mkdtemp(join(tmpdir(), 'device-package-release-link-'));
  cleanup.push(root);
  await mkdir(join(root, 'packages'), { recursive: true });
  const selectedDevice = options.currentDevice ?? device(deviceAId, 'a');
  let selectedCredential = options.currentCredential ?? credential(selectedDevice, 1);
  let selectedRelease = options.currentRelease
    ?? release(selectedDevice, releaseAId, selectedCredential.version);
  const archiveDevice = options.archiveDevice ?? selectedDevice;
  const archiveCredential = options.archiveCredential ?? selectedCredential;
  const archiveRelease = options.archiveRelease ?? selectedRelease;
  const relativePath = 'packages/device-package.zip';
  const packageBytes = personalizedArchive(
    archiveDevice,
    archiveRelease,
    archiveCredential,
    options.archivePackageUpgradeCode,
  );
  await writeFile(
    join(root, ...relativePath.split('/')),
    packageBytes,
  );

  let packageRecord: DemoClientPackage | null = null;
  let packageUpsertCalls = 0;
  let principal: Principal = {
    auth_type: 'session', id: administratorId, subject: administratorId,
    roles: ['admin'], permissions: [],
    session_id: '55555555-5555-4555-8555-555555555555',
    authentication_methods: ['pwd', 'totp'],
    mfa_authenticated_at: new Date().toISOString(),
  };
  const onboarding: DemoOnboardingSession = {
    id: '66666666-6666-4666-8666-666666666666',
    activation_code_id: '77777777-7777-4777-8777-777777777777',
    device_id: selectedDevice.id,
    identity_id: userId,
    source_ip: selectedDevice.attributes.ipv4_address as string,
    state: 'authenticated',
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
  const store = {
    getDevice: async (id: string) => id === selectedDevice.id ? selectedDevice : null,
    getLatestDemoDeviceInstallationRelease: async () => selectedRelease,
    getDeviceUninstallCredential: async () => selectedCredential,
    upsertDemoClientPackage: async (input: UpsertDemoClientPackageInput) => {
      packageUpsertCalls += 1;
      packageRecord = {
        device_id: input.device_id,
        release_id: input.release_id,
        binding_sha256: input.binding_sha256,
        uninstall_credential_version: input.uninstall_credential_version,
        filename: input.filename,
        relative_path: input.relative_path,
        sha256: input.sha256,
        size_bytes: input.size_bytes,
        registered_by: input.registered_by,
        registered_at: new Date().toISOString(),
      };
      return packageRecord;
    },
    getDemoClientPackage: async () => packageRecord,
    findDemoOnboardingSessionByTokenHash: async () => onboarding,
  } as unknown as ControlPlaneStore;
  const audit = {
    mutateForPrincipal: async <T>(
      _principal: Principal,
      _input: unknown,
      operation: (transaction: ControlPlaneStore) => Promise<T>,
    ) => operation(store),
    recordForPrincipal: async () => undefined,
  } as unknown as AuditService;
  const guard = {
    authenticate: async (request: FastifyRequest) => { request.principal = principal; },
  } as unknown as AuthGuard;
  const app = Fastify({ logger: false });
  await app.register(cookie);
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DomainError) {
      return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
    }
    if (typeof error === 'object' && error !== null && 'validation' in error && error.validation) {
      return reply.code(400).send({ error: { code: 'VALIDATION_ERROR', message: 'Request validation failed' } });
    }
    return reply.code(500).send({
      error: {
        code: 'INTERNAL_ERROR',
        message: error instanceof Error ? error.message : 'Unknown error',
      },
    });
  });
  await registerDemoOnboardingRoutes(app, { config: config(root), store, audit, guard });
  return {
    app,
    relativePath,
    packageSha256: createHash('sha256').update(packageBytes).digest('hex'),
    packageSizeBytes: packageBytes.length,
    selectedDevice,
    get release() { return selectedRelease; },
    get credential() { return selectedCredential; },
    get packageRecord() { return packageRecord; },
    get packageUpsertCalls() { return packageUpsertCalls; },
    rotate(nextRelease: DemoDeviceInstallationRelease, nextCredential: DeviceUninstallCredential) {
      selectedRelease = nextRelease;
      selectedCredential = nextCredential;
    },
    useUser() {
      principal = {
        auth_type: 'session', id: userId, subject: userId,
        roles: [], permissions: [],
        session_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
        authentication_methods: ['pwd', 'totp'],
        mfa_authenticated_at: new Date().toISOString(),
        admin_device_id: selectedDevice.id,
      };
    },
  };
}

function registrationPayload(value: Awaited<ReturnType<typeof fixture>>) {
  return {
    relative_path: value.relativePath,
    release_id: value.release.id,
    binding_sha256: value.release.binding_sha256,
    uninstall_key_version: value.credential.version,
    sha256: value.packageSha256,
    size_bytes: value.packageSizeBytes,
  };
}

describe('personalized package release linkage', () => {
  it('registers and downloads only a ZIP whose embedded provenance matches the current release', async () => {
    const value = await fixture({});
    const registered = await value.app.inject({
      method: 'PUT',
      url: `/demo-onboarding/devices/${value.selectedDevice.id}/package`,
      payload: { ...registrationPayload(value), sha256: value.packageSha256.toUpperCase() },
    });
    expect(registered.statusCode).toBe(200);
    expect(registered.json()).toMatchObject({
      device_id: value.selectedDevice.id,
      release_id: value.release.id,
      binding_sha256: value.release.binding_sha256,
      uninstall_credential_version: value.credential.version,
      sha256: value.packageSha256,
      size_bytes: value.packageSizeBytes,
    });
    expect(value.packageUpsertCalls).toBe(1);

    value.useUser();
    const downloaded = await value.app.inject({
      method: 'GET',
      url: '/access/download',
      remoteAddress: value.selectedDevice.attributes.ipv4_address as string,
      headers: { cookie: 'st_onboarding=opaque-onboarding' },
    });
    expect(downloaded.statusCode).toBe(200);
    expect(downloaded.headers['x-client-package-scope']).toBe('device');
    expect(downloaded.headers['x-content-sha256']).toBe(value.packageSha256);
    expect(downloaded.headers['content-length']).toBe(String(value.packageSizeBytes));
    expect(downloaded.headers['content-disposition']).toBe('attachment; filename="device-package.zip"');
    await value.app.close();
  });

  it('rejects an outer archive digest or byte-size mismatch before any package upsert', async () => {
    const digestMismatch = await fixture({});
    const badDigest = await digestMismatch.app.inject({
      method: 'PUT',
      url: `/demo-onboarding/devices/${digestMismatch.selectedDevice.id}/package`,
      payload: { ...registrationPayload(digestMismatch), sha256: '0'.repeat(64) },
    });
    expect(badDigest.statusCode).toBe(409);
    expect(badDigest.json().error.code).toBe('CLIENT_PACKAGE_INTEGRITY_REJECTED');
    expect(digestMismatch.packageUpsertCalls).toBe(0);
    expect(digestMismatch.packageRecord).toBeNull();
    await digestMismatch.app.close();

    const sizeMismatch = await fixture({});
    const badSize = await sizeMismatch.app.inject({
      method: 'PUT',
      url: `/demo-onboarding/devices/${sizeMismatch.selectedDevice.id}/package`,
      payload: { ...registrationPayload(sizeMismatch), size_bytes: sizeMismatch.packageSizeBytes + 1 },
    });
    expect(badSize.statusCode).toBe(409);
    expect(badSize.json().error.code).toBe('CLIENT_PACKAGE_INTEGRITY_REJECTED');
    expect(sizeMismatch.packageUpsertCalls).toBe(0);
    expect(sizeMismatch.packageRecord).toBeNull();
    await sizeMismatch.app.close();
  });

  it('requires caller-supplied outer digest and exact size before package inspection or mutation', async () => {
    const value = await fixture({});
    const { sha256: _sha256, size_bytes: _sizeBytes, ...incomplete } = registrationPayload(value);
    void _sha256;
    void _sizeBytes;
    const response = await value.app.inject({
      method: 'PUT',
      url: `/demo-onboarding/devices/${value.selectedDevice.id}/package`,
      payload: incomplete,
    });
    expect(response.statusCode).toBe(400);
    expect(response.json().error.code).toBe('VALIDATION_ERROR');
    expect(value.packageUpsertCalls).toBe(0);
    expect(value.packageRecord).toBeNull();
    await value.app.close();
  });

  it('rejects a different device archive even when request labels name the current device', async () => {
    const currentDevice = device(deviceBId, 'b');
    const currentCredential = credential(currentDevice, 1);
    const currentRelease = release(currentDevice, releaseBId, 1);
    const archiveDevice = device(deviceAId, 'a');
    const archiveCredential = credential(archiveDevice, 1);
    const archiveRelease = release(archiveDevice, releaseAId, 1);
    const value = await fixture({
      currentDevice,
      currentCredential,
      currentRelease,
      archiveDevice,
      archiveCredential,
      archiveRelease,
    });
    const response = await value.app.inject({
      method: 'PUT',
      url: `/demo-onboarding/devices/${currentDevice.id}/package`,
      payload: registrationPayload(value),
    });
    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('DEVICE_PACKAGE_PROVENANCE_REJECTED');
    await value.app.close();
  });

  it('rejects a package whose verified MSI upgrade-family claim names another device', async () => {
    const value = await fixture({
      archivePackageUpgradeCode: deviceBId.toUpperCase(),
    });
    const response = await value.app.inject({
      method: 'PUT',
      url: `/demo-onboarding/devices/${value.selectedDevice.id}/package`,
      payload: registrationPayload(value),
    });
    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('DEVICE_PACKAGE_PROVENANCE_REJECTED');
    await value.app.close();
  });

  it('rejects stale and expired release registration', async () => {
    const value = await fixture({});
    const stale = await value.app.inject({
      method: 'PUT',
      url: `/demo-onboarding/devices/${value.selectedDevice.id}/package`,
      payload: { ...registrationPayload(value), release_id: releaseBId },
    });
    expect(stale.statusCode).toBe(409);
    expect(stale.json().error.code).toBe('DEVICE_PACKAGE_RELEASE_STALE');
    await value.app.close();

    const expiredDevice = device(deviceAId, 'a');
    const expiredCredential = credential(expiredDevice, 1);
    const expiredRelease = release(
      expiredDevice,
      releaseAId,
      1,
      new Date(Date.now() - 1_000).toISOString(),
    );
    const expired = await fixture({
      currentDevice: expiredDevice,
      currentCredential: expiredCredential,
      currentRelease: expiredRelease,
    });
    const response = await expired.app.inject({
      method: 'PUT',
      url: `/demo-onboarding/devices/${expiredDevice.id}/package`,
      payload: registrationPayload(expired),
    });
    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('DEVICE_PACKAGE_RELEASE_STALE');
    await expired.app.close();
  });

  it('invalidates an already registered package after uninstall-key rotation', async () => {
    const value = await fixture({});
    const registered = await value.app.inject({
      method: 'PUT',
      url: `/demo-onboarding/devices/${value.selectedDevice.id}/package`,
      payload: registrationPayload(value),
    });
    expect(registered.statusCode).toBe(200);
    const nextCredential = credential(value.selectedDevice, 2);
    const nextRelease = release(
      value.selectedDevice,
      'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      2,
    );
    value.rotate(nextRelease, nextCredential);
    value.useUser();
    const response = await value.app.inject({
      method: 'GET',
      url: '/access/download',
      remoteAddress: value.selectedDevice.attributes.ipv4_address as string,
      headers: { cookie: 'st_onboarding=opaque-onboarding' },
    });
    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('DEVICE_PACKAGE_RELEASE_STALE');
    await value.app.close();
  });
});
