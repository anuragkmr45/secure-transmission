import 'reflect-metadata';
import {
  X509Certificate as NodeX509Certificate,
  createHash,
  generateKeyPairSync,
  sign,
  webcrypto,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  BasicConstraintsExtension,
  KeyUsageFlags,
  KeyUsagesExtension,
  PemConverter,
  Pkcs10CertificateRequest,
  Pkcs10CertificateRequestGenerator,
  X509CertificateGenerator,
  X509Crl,
} from '@peculiar/x509';
import { describe, expect, it } from 'vitest';
import { AuditService } from '../src/audit/service.js';
import { buildApp } from '../src/app.js';
import type { AppConfig } from '../src/config.js';
import {
  RaSignedDeviceAttestationFormat,
  deviceAttestationSignaturePayload,
} from '../src/domain/device-attestation.js';
import {
  createDeviceBootstrapAuthorization,
  type DeviceBootstrapAuthorizationConfiguration,
} from '../src/domain/device-bootstrap-authorization.js';
import { parseIpv4Cidr } from '../src/domain/ipv4-cidr.js';
import type { DeviceCertificateEnrollmentBody } from '../src/schemas.js';
import type { ControlPlaneStore } from '../src/store/types.js';
import type {
  AuditInput,
  Device,
  DeviceCertificateGeneration,
  DeviceTunnelCredential,
} from '../src/types.js';

const now = new Date();
const deviceId = '22222222-2222-4222-8222-222222222222';
const bootstrapAuthorizationConfiguration:
  DeviceBootstrapAuthorizationConfiguration = {
    hmacSecret: 'device-bootstrap-test-secret-with-at-least-thirty-two-bytes',
    maximumLifetimeSeconds: 3600,
  };
const proxyClientCertificate = readFileSync(
  join(process.cwd(), 'test', 'fixtures', 'proxy-client-cert.crt'),
  'utf8',
);
const thumbprint = new NodeX509Certificate(proxyClientCertificate)
  .fingerprint256
  .replaceAll(':', '')
  .toLowerCase();
const verifiedCertificateHeaders = {
  'x-st-client-cert-verified': 'SUCCESS',
  'x-st-client-cert': encodeURIComponent(proxyClientCertificate),
};
const { privateKey: tunnelPrivateKey, publicKey: tunnelPublicKey } = generateKeyPairSync('ed25519');
const { privateKey: firewallPrivateKey, publicKey: firewallPublicKey } = generateKeyPairSync('ed25519');
const { privateKey: attestationPrivateKey, publicKey: attestationPublicKey } = generateKeyPairSync('ed25519');
const device: Device = {
  id: deviceId,
  external_id: 'vpn-device-01',
  hostname: 'vpn-device-01.test',
  serial_number: 'VPN-DEVICE-01',
  owner_identity_id: null,
  device_group: 'Managed',
  certificate_serial: 'AABBCCDD01',
  certificate_status: 'valid',
  certificate_not_before: new Date(now.getTime() - 60_000).toISOString(),
  certificate_not_after: new Date(now.getTime() + 86_400_000).toISOString(),
  certificate_revoked_at: null,
  posture_state: 'compliant',
  status: 'active',
  attributes: {},
  last_seen_at: now.toISOString(),
  version: 1,
  created_at: now.toISOString(),
  updated_at: now.toISOString(),
};
const credential: DeviceTunnelCredential = {
  device_id: deviceId,
  certificate_thumbprint_sha256: thumbprint,
  public_key_spki_sha256: null,
  status: 'active',
  not_before: new Date(now.getTime() - 60_000).toISOString(),
  not_after: new Date(now.getTime() + 86_400_000).toISOString(),
  revoked_at: null,
  version: 1,
  created_at: now.toISOString(),
  updated_at: now.toISOString(),
};

function dependencies(options: {
  registeredDevice?: Device | null;
  registeredCredential?: DeviceTunnelCredential | null;
  revokedGenerations?: DeviceCertificateGeneration[];
  deviceCertificateAuthority?: AppConfig['deviceCertificateAuthority'];
  lifecycleMtls?: boolean;
  demoSharedNatSourceIp?: string;
} = {}) {
  let registeredDevice = 'registeredDevice' in options
    ? options.registeredDevice
    : device;
  let registeredCredential = 'registeredCredential' in options
    ? options.registeredCredential
    : credential;
  let certificateGenerations: DeviceCertificateGeneration[] = options.revokedGenerations
    ? [...options.revokedGenerations]
    : registeredCredential && registeredDevice
      ? [certificateGeneration(registeredDevice, registeredCredential)]
      : [];
  const consumedBootstrapAuthorizations = new Set<string>();
  const bootstrappedDevices = new Set<string>();
  let insideAuditedMutation = false;
  let lastAuditInput: AuditInput | null = null;
  const store = {
    close: async () => undefined,
    ping: async () => true,
    getAppliedMigrations: async () => ({}),
    auditedMutation: async <T>(
      input: AuditInput,
      _hmacKey: string,
      operation: (transaction: ControlPlaneStore) => Promise<T>,
    ) => {
      const deviceBefore = registeredDevice;
      const credentialBefore = registeredCredential;
      const generationsBefore = certificateGenerations.map((generation) => ({ ...generation }));
      const authorizationsBefore = new Set(consumedBootstrapAuthorizations);
      const devicesBefore = new Set(bootstrappedDevices);
      insideAuditedMutation = true;
      try {
        const result = await operation(store as unknown as ControlPlaneStore);
        lastAuditInput = input;
        return result;
      } catch (error) {
        registeredDevice = deviceBefore;
        registeredCredential = credentialBefore;
        certificateGenerations = generationsBefore;
        consumedBootstrapAuthorizations.clear();
        for (const value of authorizationsBefore) consumedBootstrapAuthorizations.add(value);
        bootstrappedDevices.clear();
        for (const value of devicesBefore) bootstrappedDevices.add(value);
        throw error;
      } finally {
        insideAuditedMutation = false;
      }
    },
    getDevice: async (id: string) => (
      id === deviceId ? registeredDevice : null
    ),
    listRevokedDeviceCertificateGenerations: async (query: { page: number; page_size: number }) => {
      const items = certificateGenerations.filter((generation) => (
        generation.status === 'revoked' || generation.status === 'replaced'
      ));
      const offset = (query.page - 1) * query.page_size;
      return {
        items: items.slice(offset, offset + query.page_size),
        total: items.length,
        page: query.page,
        page_size: query.page_size,
      };
    },
    recordDeviceCertificateGeneration: async (
      id: string,
      input: Omit<DeviceCertificateGeneration, 'device_id' | 'version' | 'created_at' | 'updated_at'>,
    ) => {
      if (!registeredDevice || id !== registeredDevice.id) return null;
      const existing = certificateGenerations.find((generation) => (
        generation.certificate_serial === input.certificate_serial
      ));
      if (!existing) {
        if (input.status === 'active' && certificateGenerations.some((generation) => (
          generation.device_id === id && generation.status === 'active'
        ))) return null;
        const created: DeviceCertificateGeneration = {
          ...input,
          device_id: id,
          version: 1,
          created_at: now.toISOString(),
          updated_at: now.toISOString(),
        };
        certificateGenerations.push(created);
        return created;
      }
      if (
        existing.device_id !== id
        || existing.status !== 'active'
        || input.status === 'active'
        || input.revoked_at === null
        || existing.certificate_thumbprint_sha256 !== input.certificate_thumbprint_sha256
        || existing.public_key_spki_sha256 !== input.public_key_spki_sha256
        || existing.not_before !== input.not_before
        || existing.not_after !== input.not_after
      ) return null;
      const transitioned: DeviceCertificateGeneration = {
        ...existing,
        status: input.status,
        revoked_at: input.revoked_at,
        version: existing.version + 1,
        updated_at: now.toISOString(),
      };
      certificateGenerations = certificateGenerations.map((generation) => (
        generation === existing ? transitioned : generation
      ));
      return transitioned;
    },
    replaceDevice: async (id: string, input: {
      expected_version: number;
      certificate_serial: string;
      certificate_status: Device['certificate_status'];
      certificate_not_before: string;
      certificate_not_after: string;
      certificate_revoked_at: string | null;
    }) => {
      if (!registeredDevice || id !== deviceId || input.expected_version !== registeredDevice.version) {
        return null;
      }
      registeredDevice = {
        ...registeredDevice,
        certificate_serial: input.certificate_serial,
        certificate_status: input.certificate_status,
        certificate_not_before: input.certificate_not_before,
        certificate_not_after: input.certificate_not_after,
        certificate_revoked_at: input.certificate_revoked_at,
        version: registeredDevice.version + 1,
      };
      return registeredDevice;
    },
    getDeviceTunnelCredential: async (id: string) => (
      id === deviceId ? registeredCredential : null
    ),
    findDeviceTunnelCredentialByThumbprint: async (value: string) => (
      value === thumbprint ? registeredCredential : null
    ),
    upsertDeviceTunnelCredential: async (id: string, input: {
      certificate_thumbprint_sha256: string;
      public_key_spki_sha256: string | null;
      status: DeviceTunnelCredential['status'];
      not_before: string;
      not_after: string;
      revoked_at: string | null;
      expected_version?: number;
    }) => {
      if (!registeredDevice || id !== deviceId) return null;
      if (input.expected_version !== undefined) {
        if (!registeredCredential || registeredCredential.version !== input.expected_version) {
          return null;
        }
      } else if (registeredCredential) {
        return null;
      }
      registeredCredential = {
        device_id: id,
        certificate_thumbprint_sha256: input.certificate_thumbprint_sha256,
        public_key_spki_sha256: input.public_key_spki_sha256,
        status: input.status,
        not_before: input.not_before,
        not_after: input.not_after,
        revoked_at: input.revoked_at,
        version: (registeredCredential?.version ?? 0) + 1,
        created_at: registeredCredential?.created_at ?? now.toISOString(),
        updated_at: now.toISOString(),
      };
      return registeredCredential;
    },
    consumeDeviceBootstrapAuthorization: async (input: {
      authorization_hash: string;
      device_id: string;
      issued_at: string;
      expires_at: string;
    }) => {
      if (!insideAuditedMutation) throw new Error('bootstrap consumption must be transactional');
      const issuedAt = Date.parse(input.issued_at);
      const expiresAt = Date.parse(input.expires_at);
      if (
        !registeredDevice
        || input.device_id !== registeredDevice.id
        || !/^[a-f0-9]{64}$/u.test(input.authorization_hash)
        || !Number.isFinite(issuedAt)
        || !Number.isFinite(expiresAt)
        || issuedAt > Date.now() + 60_000
        || expiresAt <= Date.now()
        || expiresAt <= issuedAt
        || expiresAt - issuedAt > 86_400_000
        || consumedBootstrapAuthorizations.has(input.authorization_hash)
        || bootstrappedDevices.has(input.device_id)
      ) return false;
      consumedBootstrapAuthorizations.add(input.authorization_hash);
      bootstrappedDevices.add(input.device_id);
      return true;
    },
  } as unknown as ControlPlaneStore;
  const config: AppConfig = {
    env: 'test',
    host: '127.0.0.1',
    port: 3000,
    logLevel: 'silent',
    demoBootstrapEnabled: true,
    demoLanCidr: parseIpv4Cidr('192.168.50.0/24'),
    ...(options.demoSharedNatSourceIp
      ? { demoSharedNatSourceIp: options.demoSharedNatSourceIp }
      : {}),
    trustProxy: options.demoSharedNatSourceIp ? ['10.83.0.10/32'] : false,
    cookieSecure: false,
    sessionTtlSeconds: 3600,
    sessionSecret: 'session-secret-with-at-least-32-bytes',
    fieldEncryptionKey: 'field-key-with-at-least-thirty-two-bytes',
    migrationsDir: join(process.cwd(), 'migrations'),
    publicBaseUrl: new URL('http://localhost:3000'),
    policySigning: null,
    releaseArtifactSigning: { format: 'legacy' },
    deviceCertificateBootstrapAuthorization:
      bootstrapAuthorizationConfiguration,
    deviceCertificateAuthority: options.deviceCertificateAuthority ?? null,
    tunnelBroker: options.lifecycleMtls ? {
      signing: {
        privateKeyPem: tunnelPrivateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
        publicKeyPem: tunnelPublicKey.export({ type: 'spki', format: 'pem' }).toString(),
        keyId: 'test-tunnel-signing',
      },
      tunnelAssertionSigning: {
        format: 'legacy',
        acceptanceMode: 'migration',
      },
      firewallSigning: {
        privateKeyPem: firewallPrivateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
        publicKeyPem: firewallPublicKey.export({ type: 'spki', format: 'pem' }).toString(),
        keyId: 'test-firewall-signing',
      },
      gatewayIds: ['gateway-rack-a-01'],
      gatewayPools: {
        'gateway-rack-a-01': { canonical: '10.90.10.0/24', network: 173672960, broadcast: 173673215, prefix: 24 },
      },
      gatewayProtectedNetworks: {
        'gateway-rack-a-01': { canonical: '10.80.0.0/24', network: 173015040, broadcast: 173015295, prefix: 24 },
      },
      gatewayProtectedDnsServers: {
        'gateway-rack-a-01': '10.80.0.53',
      },
      gatewayEndpoints: [{ gatewayId: 'gateway-rack-a-01', protocol: 'ikev2', host: '10.20.50.11', port: 500 }],
      gatewayRuntimeHeartbeatTtlSeconds: 15,
      gatewayMaximumSessions: 100,
      sourceZone: 'managed_clients',
      publicOrigin: new URL('https://broker.localhost.test'),
      trustMtlsProxyHeaders: true,
      mtlsProxyCidrs: ['127.0.0.1/32'],
      sessionTtlSeconds: 3600,
      heartbeatLeaseSeconds: 180,
      firewallSnapshotTtlSeconds: 300,
    } : null,
    database: { max: 1, ssl: false, connectionString: 'postgres://unused' },
  };
  return {
    config,
    store,
    audit: new AuditService(store, config.fieldEncryptionKey),
    state: {
      get device() { return registeredDevice; },
      get credential() { return registeredCredential; },
      get certificateGenerations() { return certificateGenerations; },
      get consumedBootstrapCount() { return consumedBootstrapAuthorizations.size; },
      get lastAuditInput() { return lastAuditInput; },
      setCredential(value: DeviceTunnelCredential | null) { registeredCredential = value; },
    },
  };
}

const enrollmentBody: DeviceCertificateEnrollmentBody = {
  device_id: deviceId,
  csr_der: 'AQIDBA',
  attestation: {
    format: 'windows-ncrypt-claim-v1',
    statement: 'BQYHCA',
    metadata: { provider: 'Microsoft Platform Crypto Provider' },
  },
};

function bootstrapAuthorization(): string {
  const token = createDeviceBootstrapAuthorization(
    bootstrapAuthorizationConfiguration,
    deviceId,
    300,
  );
  return `Bearer ${token.authorization}`;
}

async function demoCertificateAuthorityConfig(
  allowUnattestedDemoIssuance = true,
  attestationVerifier: NonNullable<AppConfig['deviceCertificateAuthority']>['attestationVerifier'] = null,
  notBefore = new Date(now.getTime() - 60_000),
): Promise<AppConfig['deviceCertificateAuthority']> {
  const algorithm = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;
  const keys = await webcrypto.subtle.generateKey(algorithm, true, ['sign', 'verify']);
  const certificate = await X509CertificateGenerator.createSelfSigned({
    name: 'CN=Secure Transmission Demo Device CA',
    keys,
    signingAlgorithm: algorithm,
    notBefore,
    notAfter: new Date(now.getTime() + 90 * 86_400_000),
    extensions: [
      new BasicConstraintsExtension(true, 0, true),
      new KeyUsagesExtension(KeyUsageFlags.keyCertSign | KeyUsageFlags.cRLSign, true),
    ],
  });
  const privateKeyDer = await webcrypto.subtle.exportKey('pkcs8', keys.privateKey);
  return {
    certificatePem: certificate.toString('pem'),
    privateKeyPem: PemConverter.encode(privateKeyDer, 'PRIVATE KEY'),
    keyId: 'demo-device-ca',
    issuerCertificatesPem: [],
    leafValidityDays: 30,
    crlValidityHours: 24,
    allowUnattestedDemoIssuance,
    attestationVerifier,
  };
}

function attestationVerifierConfig(): NonNullable<AppConfig['deviceCertificateAuthority']>['attestationVerifier'] {
  return {
    verifier: 'ra-signed-verdict-v1',
    publicKeyPem: attestationPublicKey.export({ type: 'spki', format: 'pem' }).toString(),
    keyId: 'ra-attestation-2026',
    maxStatementAgeSeconds: 600,
    maxClockSkewSeconds: 60,
  };
}

function revokedDevice(overrides: Partial<Device> = {}): Device {
  return {
    ...device,
    id: '33333333-3333-4333-8333-333333333333',
    external_id: 'vpn-device-revoked',
    hostname: 'vpn-device-revoked.test',
    certificate_serial: '0A:BC:01',
    certificate_status: 'revoked',
    certificate_revoked_at: new Date(now.getTime() - 30_000).toISOString(),
    ...overrides,
  };
}

function certificateGeneration(
  sourceDevice: Device,
  sourceCredential: DeviceTunnelCredential | null = null,
): DeviceCertificateGeneration {
  return {
    certificate_serial: sourceDevice.certificate_serial,
    device_id: sourceDevice.id,
    certificate_thumbprint_sha256: sourceCredential?.certificate_thumbprint_sha256 ?? null,
    public_key_spki_sha256: sourceCredential?.public_key_spki_sha256 ?? null,
    status: sourceDevice.certificate_status === 'revoked'
      ? 'revoked'
      : sourceCredential?.status ?? 'active',
    not_before: sourceCredential?.not_before ?? sourceDevice.certificate_not_before,
    not_after: sourceCredential?.not_after ?? sourceDevice.certificate_not_after,
    revoked_at: sourceDevice.certificate_revoked_at ?? sourceCredential?.revoked_at ?? null,
    version: 1,
    created_at: sourceDevice.created_at,
    updated_at: sourceDevice.updated_at,
  };
}

async function certificateSigningRequestDer(): Promise<string> {
  return (await certificateSigningRequestFixture()).csrDer;
}

async function certificateSigningRequestFixture(): Promise<{
  csrDer: string;
  csrSha256: string;
  publicKeySpkiSha256: string;
}> {
  const algorithm = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;
  const keys = await webcrypto.subtle.generateKey(algorithm, true, ['sign', 'verify']);
  const csr = await Pkcs10CertificateRequestGenerator.create({
    name: `CN=${device.hostname}`,
    keys,
    signingAlgorithm: algorithm,
  });
  const csrDer = csr.toString('base64url');
  const parsed = new Pkcs10CertificateRequest(Buffer.from(csrDer, 'base64url'));
  return {
    csrDer,
    csrSha256: sha256Hex(Buffer.from(csrDer, 'base64url')),
    publicKeySpkiSha256: sha256Hex(Buffer.from(parsed.publicKey.rawData)),
  };
}

function raSignedAttestation(csr: {
  csrSha256: string;
  publicKeySpkiSha256: string;
}, overrides: Partial<{
  deviceId: string;
  csrSha256: string;
  publicKeySpkiSha256: string;
  keyId: string;
}> = {}): NonNullable<typeof enrollmentBody.attestation> {
  const statement = Buffer.from(JSON.stringify({
    version: 1,
    device_id: overrides.deviceId ?? deviceId,
    csr_sha256: overrides.csrSha256 ?? csr.csrSha256,
    public_key_spki_sha256: overrides.publicKeySpkiSha256 ?? csr.publicKeySpkiSha256,
    verdict: 'approved',
    issued_at: new Date(now.getTime() - 1_000).toISOString(),
    expires_at: new Date(now.getTime() + 60_000).toISOString(),
  }), 'utf8');
  return {
    format: RaSignedDeviceAttestationFormat,
    statement: statement.toString('base64url'),
    metadata: {
      ra_signature_alg: 'Ed25519',
      ra_signature_key_id: overrides.keyId ?? 'ra-attestation-2026',
      ra_signature: sign(
        null,
        deviceAttestationSignaturePayload(statement),
        attestationPrivateKey,
      ).toString('base64url'),
    },
  };
}

function sha256Hex(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

describe('device certificate lifecycle intake', () => {
  it('accepts strict enrollment input but fails closed until a CA signer is commissioned', async () => {
    const app = await buildApp(dependencies({ registeredCredential: null }));

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/enroll',
      headers: {
        authorization: bootstrapAuthorization(),
        'content-type': 'application/json',
      },
      payload: enrollmentBody,
    });

    expect(response.statusCode).toBe(503);
    expect(response.json().error).toMatchObject({
      code: 'CERTIFICATE_AUTHORITY_NOT_COMMISSIONED',
      details: { operation: 'enrollment' },
    });
    await app.close();
  });

  it('rejects enrollment without a commissioned bootstrap bearer before CA handling', async () => {
    const app = await buildApp(dependencies());

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/enroll',
      headers: { 'content-type': 'application/json' },
      payload: enrollmentBody,
    });

    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('BOOTSTRAP_AUTHORIZATION_REQUIRED');
    await app.close();
  });

  it('rejects unexpected lifecycle JSON properties', async () => {
    const app = await buildApp(dependencies());

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/enroll',
      headers: {
        authorization: bootstrapAuthorization(),
        'content-type': 'application/json',
      },
      payload: { ...enrollmentBody, pfx_password: 'must-not-exist' },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.code).toBe('VALIDATION_ERROR');
    await app.close();
  });

  it('requires an active existing credential for renewal before CA handling', async () => {
    const app = await buildApp(dependencies({ lifecycleMtls: true }));

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/renew',
      headers: { 'content-type': 'application/json', ...verifiedCertificateHeaders },
      payload: {
        device_id: deviceId,
        current_certificate_thumbprint_sha256: thumbprint.toUpperCase(),
        csr_der: 'AQIDBA',
        attestation: null,
      },
    });

    expect(response.statusCode).toBe(503);
    expect(response.json().error).toMatchObject({
      code: 'CERTIFICATE_AUTHORITY_NOT_COMMISSIONED',
      details: { operation: 'renewal' },
    });
    await app.close();
  });

  it('rejects renewal without a verified mTLS device certificate proof', async () => {
    const app = await buildApp(dependencies({ lifecycleMtls: true }));

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/renew',
      headers: { 'content-type': 'application/json' },
      payload: {
        device_id: deviceId,
        current_certificate_thumbprint_sha256: thumbprint,
        csr_der: 'AQIDBA',
        attestation: null,
      },
    });

    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_REQUIRED');
    await app.close();
  });

  it('rejects renewal when the presented mTLS certificate does not match the credential thumbprint', async () => {
    const app = await buildApp(dependencies({ lifecycleMtls: true }));

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/renew',
      headers: { 'content-type': 'application/json', ...verifiedCertificateHeaders },
      payload: {
        device_id: deviceId,
        current_certificate_thumbprint_sha256: 'bb'.repeat(32),
        csr_der: 'AQIDBA',
        attestation: null,
      },
    });

    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_PROOF_MISMATCH');
    await app.close();
  });

  it('fails closed on malformed stored credential validity windows before lifecycle CA handling', async () => {
    const app = await buildApp(dependencies({
      lifecycleMtls: true,
      registeredCredential: {
        ...credential,
        not_after: 'not-a-timestamp',
      },
    }));

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/renew',
      headers: { 'content-type': 'application/json', ...verifiedCertificateHeaders },
      payload: {
        device_id: deviceId,
        current_certificate_thumbprint_sha256: thumbprint,
        csr_der: 'AQIDBA',
        attestation: null,
      },
    });

    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_CREDENTIAL_NOT_ACTIVE');
    await app.close();
  });

  it('fails closed on malformed stored device certificate validity windows before renewal and revocation', async () => {
    const malformedDevice = {
      ...device,
      certificate_not_after: 'not-a-timestamp',
    };
    for (const operation of ['renew', 'revoke'] as const) {
      const app = await buildApp(dependencies({
        lifecycleMtls: true,
        registeredDevice: malformedDevice,
      }));
      const response = await app.inject({
        method: 'POST',
        url: `/api/v1/device-certificates/${operation}`,
        headers: { 'content-type': 'application/json', ...verifiedCertificateHeaders },
        payload: operation === 'renew'
          ? {
              device_id: deviceId,
              current_certificate_thumbprint_sha256: thumbprint,
              csr_der: 'AQIDBA',
              attestation: null,
            }
          : {
              device_id: deviceId,
              certificate_thumbprint_sha256: thumbprint,
              reason: 'device_retired',
            },
      });

      expect(response.statusCode).toBe(403);
      expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_NOT_ACTIVE');
      await app.close();
    }
  });

  it('rejects revocation for a mismatched credential before CA handling', async () => {
    const app = await buildApp(dependencies({ registeredCredential: null, lifecycleMtls: true }));

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/revoke',
      headers: { 'content-type': 'application/json', ...verifiedCertificateHeaders },
      payload: {
        device_id: deviceId,
        certificate_thumbprint_sha256: thumbprint,
        reason: 'device_retired',
      },
    });

    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_CREDENTIAL_NOT_ACTIVE');
    await app.close();
  });

  it('issues a demo-only certificate chain without PFX material when explicitly commissioned for unattested demo issuance', async () => {
    const fixture = dependencies({
      registeredCredential: null,
      deviceCertificateAuthority: await demoCertificateAuthorityConfig(),
    });
    const app = await buildApp(fixture);

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/enroll',
      headers: {
        authorization: bootstrapAuthorization(),
        'content-type': 'application/json',
      },
      payload: { ...enrollmentBody, csr_der: await certificateSigningRequestDer() },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json();
    expect(Object.keys(body).sort()).toEqual(['ike_identity', 'issuer_certificates_der', 'leaf_certificate_der']);
    expect(body.issuer_certificates_der).toHaveLength(1);
    expect(body.ike_identity).toMatch(/^st-[0-9a-f]{32}-[a-z2-7]{26}$/u);
    const leaf = new NodeX509Certificate(Buffer.from(body.leaf_certificate_der, 'base64url'));
    expect(leaf.ca).toBe(false);
    expect(leaf.subject).toBe(`CN=${body.ike_identity}`);
    expect(leaf.subjectAltName?.startsWith(`DNS:${body.ike_identity},`)).toBe(true);
    expect(leaf.subjectAltName).toContain(`DNS:${device.hostname}`);
    expect(leaf.subjectAltName).toContain(`URI:urn:secure-transmission:device:${device.id}`);
    expect(leaf.subjectAltName).toContain(`URI:urn:secure-transmission:device:${device.id}:certificate:`);
    expect(fixture.state.credential?.status).toBe('active');
    expect(fixture.state.credential?.certificate_thumbprint_sha256).toMatch(/^[a-f0-9]{64}$/u);
    await app.close();
  });

  it('classifies malformed CSR input as a client error and rolls back bootstrap consumption', async () => {
    const fixture = dependencies({
      registeredCredential: null,
      deviceCertificateAuthority: await demoCertificateAuthorityConfig(),
    });
    const app = await buildApp(fixture);
    try {
      const response = await app.inject({
        method: 'POST', url: '/api/v1/device-certificates/enroll',
        headers: { authorization: bootstrapAuthorization(), 'content-type': 'application/json' },
        payload: { ...enrollmentBody, csr_der: 'AQIDBA' },
      });
      expect(response.statusCode).toBe(400);
      expect(response.json().error.code).toBe('INVALID_CERTIFICATE_SIGNING_REQUEST');
      expect(fixture.state.consumedBootstrapCount).toBe(0);
      expect(fixture.state.credential).toBeNull();
    } finally {
      await app.close();
    }
  });

  it('does not backdate a leaf certificate beyond its newly active issuer', async () => {
    const ca = (await demoCertificateAuthorityConfig(true, null, new Date(Date.now() - 5_000)))!;
    const fixture = dependencies({ registeredCredential: null, deviceCertificateAuthority: ca });
    const app = await buildApp(fixture);
    try {
      const response = await app.inject({
        method: 'POST', url: '/api/v1/device-certificates/enroll',
        headers: { authorization: bootstrapAuthorization(), 'content-type': 'application/json' },
        payload: { ...enrollmentBody, csr_der: await certificateSigningRequestDer() },
      });
      expect(response.statusCode).toBe(200);
      const leaf = new NodeX509Certificate(Buffer.from(response.json().leaf_certificate_der, 'base64url'));
      const issuer = new NodeX509Certificate(ca.certificatePem);
      expect(leaf.validFromDate.getTime()).toBeGreaterThanOrEqual(issuer.validFromDate.getTime());
    } finally {
      await app.close();
    }
  });

  it('binds initial LAN-demo certificate enrollment to the approved inventory source IP', async () => {
    const fixture = dependencies({
      registeredDevice: {
        ...device,
        attributes: {
          onboarding_workflow: 'lan-demo',
          ipv4_address: '192.168.50.20',
        },
      },
      registeredCredential: null,
      deviceCertificateAuthority: await demoCertificateAuthorityConfig(),
    });
    const app = await buildApp(fixture);
    const token = bootstrapAuthorization();
    const payload = { ...enrollmentBody, csr_der: await certificateSigningRequestDer() };
    const rejected = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/enroll',
      remoteAddress: '192.168.50.21',
      headers: { authorization: token, 'content-type': 'application/json' },
      payload,
    });
    expect(rejected.statusCode).toBe(403);
    expect(rejected.json().error.code).toBe('BOOTSTRAP_ENROLLMENT_SOURCE_REJECTED');
    expect(fixture.state.consumedBootstrapCount).toBe(0);

    const accepted = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/enroll',
      remoteAddress: '192.168.50.20',
      headers: { authorization: token, 'content-type': 'application/json' },
      payload,
    });
    expect(accepted.statusCode).toBe(200);
    expect(fixture.state.consumedBootstrapCount).toBe(1);
    expect(fixture.state.lastAuditInput).toMatchObject({
      source_ip: '192.168.50.20',
      details: {
        source_binding_mode: 'exact-ip',
        observed_source_ip: '192.168.50.20',
        expected_source_ip: '192.168.50.20',
      },
    });
    await app.close();
  });

  it('allows only the configured Docker Desktop shared-NAT source for LAN-demo enrollment', async () => {
    const fixture = dependencies({
      registeredDevice: {
        ...device,
        attributes: {
          onboarding_workflow: 'lan-demo',
          ipv4_address: '192.168.50.20',
        },
      },
      registeredCredential: null,
      deviceCertificateAuthority: await demoCertificateAuthorityConfig(),
      demoSharedNatSourceIp: '10.83.0.1',
    });
    const app = await buildApp(fixture);
    const token = bootstrapAuthorization();
    const request = async (forwardedSource: string, remoteAddress = '10.83.0.10') => app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/enroll',
      remoteAddress,
      headers: {
        authorization: token,
        'content-type': 'application/json',
        'x-forwarded-for': forwardedSource,
      },
      payload: { ...enrollmentBody, csr_der: await certificateSigningRequestDer() },
    });

    for (const source of ['10.83.0.2', '192.168.50.21']) {
      const rejected = await request(source);
      expect(rejected.statusCode).toBe(403);
      expect(rejected.json().error.code).toBe('BOOTSTRAP_ENROLLMENT_SOURCE_REJECTED');
    }
    const untrustedProxy = await request('10.83.0.1', '10.83.0.99');
    expect(untrustedProxy.statusCode).toBe(403);
    expect(fixture.state.consumedBootstrapCount).toBe(0);

    const accepted = await request('10.83.0.1');
    expect(accepted.statusCode).toBe(200);
    expect(fixture.state.consumedBootstrapCount).toBe(1);
    expect(fixture.state.lastAuditInput).toMatchObject({
      source_ip: '10.83.0.1',
      details: {
        source_binding_mode: 'shared-nat',
        observed_source_ip: '10.83.0.1',
        expected_source_ip: '192.168.50.20',
      },
    });
    await app.close();
  });

  it('consumes bootstrap authorization once and rejects replay even if the credential record later disappears', async () => {
    const fixture = dependencies({
      registeredCredential: null,
      deviceCertificateAuthority: await demoCertificateAuthorityConfig(),
    });
    const app = await buildApp(fixture);
    const token = createDeviceBootstrapAuthorization(
      bootstrapAuthorizationConfiguration,
      deviceId,
      300,
    );
    const request = {
      method: 'POST' as const,
      url: '/api/v1/device-certificates/enroll',
      headers: {
        authorization: `Bearer ${token.authorization}`,
        'content-type': 'application/json',
      },
      payload: { ...enrollmentBody, csr_der: await certificateSigningRequestDer() },
    };

    const first = await app.inject(request);
    expect(first.statusCode).toBe(200);
    expect(fixture.state.consumedBootstrapCount).toBe(1);

    fixture.state.setCredential(null);
    const replay = await app.inject(request);
    expect(replay.statusCode).toBe(409);
    expect(replay.json().error.code).toBe('BOOTSTRAP_AUTHORIZATION_REPLAYED');
    expect(fixture.state.credential).toBeNull();
    expect(fixture.state.consumedBootstrapCount).toBe(1);
    await app.close();
  });

  it.each(['revoked', 'replaced'] as const)(
    'never reactivates a %s credential through a copied still-valid bootstrap package',
    async (status) => {
      const fixture = dependencies({
        registeredCredential: {
          ...credential,
          status,
          revoked_at: new Date(Date.now() - 1_000).toISOString(),
        },
        deviceCertificateAuthority: await demoCertificateAuthorityConfig(),
      });
      const app = await buildApp(fixture);
      const response = await app.inject({
        method: 'POST',
        url: '/api/v1/device-certificates/enroll',
        headers: {
          authorization: bootstrapAuthorization(),
          'content-type': 'application/json',
        },
        payload: { ...enrollmentBody, csr_der: await certificateSigningRequestDer() },
      });

      expect(response.statusCode).toBe(409);
      expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_ALREADY_ENROLLED');
      expect(fixture.state.credential?.status).toBe(status);
      expect(fixture.state.consumedBootstrapCount).toBe(0);
      await app.close();
    },
  );

  it('keeps production-style CA commissioning fail-closed until attestation verification is commissioned', async () => {
    const app = await buildApp(dependencies({
      registeredCredential: null,
      deviceCertificateAuthority: await demoCertificateAuthorityConfig(false),
    }));

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/enroll',
      headers: {
        authorization: bootstrapAuthorization(),
        'content-type': 'application/json',
      },
      payload: { ...enrollmentBody, csr_der: await certificateSigningRequestDer() },
    });

    expect(response.statusCode).toBe(503);
    expect(response.json().error.code).toBe('TPM_ATTESTATION_VERIFIER_NOT_COMMISSIONED');
    await app.close();
  });

  it('issues a production-style certificate when a commissioned RA attestation verdict matches the device CSR', async () => {
    const csr = await certificateSigningRequestFixture();
    const fixture = dependencies({
      registeredCredential: null,
      deviceCertificateAuthority: await demoCertificateAuthorityConfig(false, attestationVerifierConfig()),
    });
    const app = await buildApp(fixture);

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/enroll',
      headers: {
        authorization: bootstrapAuthorization(),
        'content-type': 'application/json',
      },
      payload: {
        ...enrollmentBody,
        csr_der: csr.csrDer,
        attestation: raSignedAttestation(csr),
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json();
    expect(body.leaf_certificate_der).toEqual(expect.any(String));
    expect(body.attestation_verification).toEqual({
      kind: 'secure-transmission.device-enrollment-attestation-verification.v1',
      verified: true,
      verifier: 'ra-signed-verdict-v1',
      key_id: 'ra-attestation-2026',
      device_id: device.id,
      csr_sha256: csr.csrSha256,
      public_key_spki_sha256: csr.publicKeySpkiSha256,
    });
    expect(fixture.state.credential?.public_key_spki_sha256).toBe(csr.publicKeySpkiSha256);
    await app.close();
  });

  it('rejects a production-style enrollment when the RA attestation verdict is bound to a different CSR', async () => {
    const csr = await certificateSigningRequestFixture();
    const fixture = dependencies({
      registeredCredential: null,
      deviceCertificateAuthority: await demoCertificateAuthorityConfig(false, attestationVerifierConfig()),
    });
    const app = await buildApp(fixture);

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/enroll',
      headers: {
        authorization: bootstrapAuthorization(),
        'content-type': 'application/json',
      },
      payload: {
        ...enrollmentBody,
        csr_der: csr.csrDer,
        attestation: raSignedAttestation(csr, { csrSha256: '00'.repeat(32) }),
      },
    });

    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('DEVICE_ATTESTATION_REJECTED');
    expect(fixture.state.credential).toBeNull();
    await app.close();
  });

  it('rejects production renewal when attestation verification is not commissioned', async () => {
    const fixture = dependencies({
      deviceCertificateAuthority: await demoCertificateAuthorityConfig(false),
      lifecycleMtls: true,
    });
    const app = await buildApp(fixture);

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/renew',
      headers: { 'content-type': 'application/json', ...verifiedCertificateHeaders },
      payload: {
        device_id: deviceId,
        current_certificate_thumbprint_sha256: thumbprint.toUpperCase(),
        csr_der: await certificateSigningRequestDer(),
        attestation: null,
      },
    });

    expect(response.statusCode).toBe(503);
    expect(response.json().error.code).toBe('TPM_ATTESTATION_VERIFIER_NOT_COMMISSIONED');
    await app.close();
  });

  it('rejects production renewal when the RA attestation verdict is missing', async () => {
    const csr = await certificateSigningRequestFixture();
    const fixture = dependencies({
      registeredCredential: { ...credential, public_key_spki_sha256: '11'.repeat(32) },
      deviceCertificateAuthority: await demoCertificateAuthorityConfig(false, attestationVerifierConfig()),
      lifecycleMtls: true,
    });
    const app = await buildApp(fixture);

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/renew',
      headers: { 'content-type': 'application/json', ...verifiedCertificateHeaders },
      payload: {
        device_id: deviceId,
        current_certificate_thumbprint_sha256: thumbprint,
        csr_der: csr.csrDer,
        attestation: null,
      },
    });

    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('DEVICE_ATTESTATION_REJECTED');
    await app.close();
  });

  it('renews an active credential only with mTLS proof, RA attestation, and a rotated CSR key', async () => {
    const csr = await certificateSigningRequestFixture();
    const fixture = dependencies({
      registeredCredential: { ...credential, public_key_spki_sha256: '11'.repeat(32) },
      deviceCertificateAuthority: await demoCertificateAuthorityConfig(false, attestationVerifierConfig()),
      lifecycleMtls: true,
    });
    const app = await buildApp(fixture);

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/renew',
      headers: { 'content-type': 'application/json', ...verifiedCertificateHeaders },
      payload: {
        device_id: deviceId,
        current_certificate_thumbprint_sha256: thumbprint.toUpperCase(),
        csr_der: csr.csrDer,
        attestation: raSignedAttestation(csr),
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json();
    expect(body.leaf_certificate_der).toEqual(expect.any(String));
    expect(body.attestation_verification).toEqual({
      kind: 'secure-transmission.device-enrollment-attestation-verification.v1',
      verified: true,
      verifier: 'ra-signed-verdict-v1',
      key_id: 'ra-attestation-2026',
      device_id: device.id,
      csr_sha256: csr.csrSha256,
      public_key_spki_sha256: csr.publicKeySpkiSha256,
    });
    expect(fixture.state.credential?.certificate_thumbprint_sha256).not.toBe(thumbprint);
    expect(fixture.state.credential?.public_key_spki_sha256).toBe(csr.publicKeySpkiSha256);
    expect(fixture.state.certificateGenerations).toEqual(expect.arrayContaining([
      expect.objectContaining({
        certificate_serial: device.certificate_serial,
        certificate_thumbprint_sha256: thumbprint,
        status: 'replaced',
        revoked_at: expect.any(String),
      }),
      expect.objectContaining({
        certificate_serial: fixture.state.device?.certificate_serial,
        certificate_thumbprint_sha256: fixture.state.credential?.certificate_thumbprint_sha256,
        status: 'active',
        revoked_at: null,
      }),
    ]));
    await app.close();
  });

  it('rejects renewal when the CSR reuses the active credential public key', async () => {
    const csr = await certificateSigningRequestFixture();
    const fixture = dependencies({
      registeredCredential: { ...credential, public_key_spki_sha256: csr.publicKeySpkiSha256 },
      deviceCertificateAuthority: await demoCertificateAuthorityConfig(),
      lifecycleMtls: true,
    });
    const app = await buildApp(fixture);

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/renew',
      headers: { 'content-type': 'application/json', ...verifiedCertificateHeaders },
      payload: {
        device_id: deviceId,
        current_certificate_thumbprint_sha256: thumbprint,
        csr_der: csr.csrDer,
        attestation: null,
      },
    });

    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_KEY_REUSE_REJECTED');
    expect(fixture.state.credential?.certificate_thumbprint_sha256).toBe(thumbprint);
    await app.close();
  });

  it('revokes an active credential with an empty 204 response', async () => {
    const fixture = dependencies({
      deviceCertificateAuthority: await demoCertificateAuthorityConfig(),
      lifecycleMtls: true,
    });
    const app = await buildApp(fixture);

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/device-certificates/revoke',
      headers: { 'content-type': 'application/json', ...verifiedCertificateHeaders },
      payload: {
        device_id: deviceId,
        certificate_thumbprint_sha256: thumbprint,
        reason: 'device_retired',
      },
    });

    expect(response.statusCode).toBe(204);
    expect(response.body).toBe('');
    expect(fixture.state.credential?.status).toBe('revoked');
    expect(fixture.state.credential?.revoked_at).toEqual(expect.any(String));
    expect(fixture.state.device?.certificate_status).toBe('revoked');
    expect(fixture.state.certificateGenerations).toContainEqual(expect.objectContaining({
      certificate_serial: device.certificate_serial,
      certificate_thumbprint_sha256: thumbprint,
      status: 'revoked',
      revoked_at: expect.any(String),
    }));
    await app.close();
  });

  it('publishes a CA-signed DER CRL containing revoked and replaced certificate generations', async () => {
    const revoked = certificateGeneration(revokedDevice());
    const replaced: DeviceCertificateGeneration = {
      ...revoked,
      certificate_serial: '0A:BC:02',
      certificate_thumbprint_sha256: 'ab'.repeat(32),
      status: 'replaced',
    };
    const app = await buildApp(dependencies({
      deviceCertificateAuthority: await demoCertificateAuthorityConfig(),
      revokedGenerations: [revoked, replaced],
    }));

    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/device-certificates/crl',
    });

    expect(response.statusCode).toBe(200);
    expect(response.headers['content-type']).toMatch(/^application\/pkix-crl/u);
    expect(response.headers['x-st-crl-revoked-count']).toBe('2');
    expect(response.headers['x-st-crl-this-update']).toEqual(expect.any(String));
    expect(response.headers['x-st-crl-next-update']).toEqual(expect.any(String));
    expect(response.rawPayload[0]).toBe(0x30);
    const crl = new X509Crl(response.rawPayload);
    expect(crl.issuer).toBe('CN=Secure Transmission Demo Device CA');
    expect(crl.entries).toHaveLength(2);
    expect(crl.findRevoked('0abc01')).not.toBeNull();
    expect(crl.findRevoked('0abc02')).not.toBeNull();
    await app.close();
  });

  it('fails CRL publication closed until CA material is commissioned', async () => {
    const app = await buildApp(dependencies({
      revokedGenerations: [certificateGeneration(revokedDevice())],
    }));

    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/device-certificates/crl',
    });

    expect(response.statusCode).toBe(503);
    expect(response.json().error).toMatchObject({
      code: 'CERTIFICATE_AUTHORITY_NOT_COMMISSIONED',
      details: { operation: 'crl' },
    });
    await app.close();
  });

  it('rejects CRL signing with a CA that is not yet valid', async () => {
    const app = await buildApp(dependencies({
      deviceCertificateAuthority: await demoCertificateAuthorityConfig(
        true, null, new Date(Date.now() + 86_400_000),
      ),
    }));
    try {
      const response = await app.inject({ method: 'GET', url: '/api/v1/device-certificates/crl' });
      expect(response.statusCode).toBe(503);
      expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_CA_NOT_ACTIVE');
    } finally {
      await app.close();
    }
  });

  it('takes one bounded CRL row snapshot even when an earlier count is stale', async () => {
    const fixture = dependencies({ deviceCertificateAuthority: await demoCertificateAuthorityConfig() });
    let reads = 0;
    fixture.store.listRevokedDeviceCertificateGenerations = async (query) => {
      reads += 1;
      expect(query).toEqual({ page: 1, page_size: 100_001 });
      return { items: [certificateGeneration(revokedDevice())], total: 501, ...query };
    };
    const app = await buildApp(fixture);
    try {
      const response = await app.inject({ method: 'GET', url: '/api/v1/device-certificates/crl' });
      expect(response.statusCode).toBe(200);
      expect(response.headers['x-st-crl-revoked-count']).toBe('1');
      expect(reads).toBe(1);
    } finally {
      await app.close();
    }
  });

  it('rejects CRL row overflow even when the count read was within its limit', async () => {
    const fixture = dependencies({ deviceCertificateAuthority: await demoCertificateAuthorityConfig() });
    fixture.store.listRevokedDeviceCertificateGenerations = async (query) => ({
      items: Array.from({ length: 100_001 }, () => certificateGeneration(revokedDevice())),
      total: 100_000, ...query,
    });
    const app = await buildApp(fixture);
    try {
      const response = await app.inject({ method: 'GET', url: '/api/v1/device-certificates/crl' });
      expect(response.statusCode).toBe(503);
      expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_CRL_TOO_LARGE');
    } finally {
      await app.close();
    }
  });
});
