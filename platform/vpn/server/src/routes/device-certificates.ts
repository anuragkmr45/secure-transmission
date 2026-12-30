import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { AuditService } from '../audit/service.js';
import type { AppConfig } from '../config.js';
import type {
  DeviceCertificateAuthority,
  DeviceEnrollmentAttestationVerification,
} from '../domain/device-certificate-authority.js';
import {
  verifyDeviceBootstrapAuthorization,
  type DeviceBootstrapAuthorizationConfiguration,
} from '../domain/device-bootstrap-authorization.js';
import {
  requireDemoSourceBinding,
  type DemoSourceBinding,
} from '../domain/demo-source-binding.js';
import { DomainError } from '../errors.js';
import { peerThumbprint } from '../http/mtls-peer.js';
import {
  DeviceCertificateEnrollmentBodySchema,
  DeviceCertificateRenewalBodySchema,
  DeviceCertificateRevocationBodySchema,
  type DeviceCertificateEnrollmentBody,
  type DeviceCertificateRenewalBody,
  type DeviceCertificateRevocationBody,
} from '../schemas.js';
import type { ControlPlaneStore } from '../store/types.js';
import type { Device, DeviceCertificateGeneration, DeviceTunnelCredential } from '../types.js';

interface DeviceCertificateLifecycleDependencies {
  store: ControlPlaneStore;
  audit: AuditService;
  certificateAuthority: DeviceCertificateAuthority | null;
  bootstrapAuthorization:
    DeviceBootstrapAuthorizationConfiguration | null;
  mtlsProxy: NonNullable<AppConfig['tunnelBroker']> | null;
  config: AppConfig;
}

export async function registerDeviceCertificateRoutes(
  app: FastifyInstance,
  deps: DeviceCertificateLifecycleDependencies,
) {
  app.get('/device-certificates/crl', async (_request, reply) => {
    const authority = requireCertificateAuthority(deps, 'crl');
    const revokedGenerations = await collectRevokedDeviceCertificateGenerations(deps.store);
    const crl = await authority.issueRevocationList({
      entries: revokedGenerations.map((generation) => ({
        serialNumber: generation.certificate_serial,
        revokedAt: generation.revoked_at!,
      })),
    });
    reply
      .type('application/pkix-crl')
      .header('x-st-crl-this-update', crl.thisUpdate)
      .header('x-st-crl-next-update', crl.nextUpdate)
      .header('x-st-crl-revoked-count', String(crl.revokedCertificateCount));
    return reply.send(crl.crlDer);
  });

  app.post<{ Body: DeviceCertificateEnrollmentBody }>('/device-certificates/enroll', {
    schema: { body: DeviceCertificateEnrollmentBodySchema },
  }, async (request) => {
    const bootstrap = requireBootstrapAuthorization(
      request,
      deps.bootstrapAuthorization,
      request.body.device_id,
    );
    const authority = requireCertificateAuthority(deps, 'enrollment');
    const approvedDevice = await requireActiveDevice(deps.store, request.body.device_id);
    const sourceBinding = requireApprovedDemoEnrollmentSource(
      approvedDevice,
      request.ip,
      deps.config,
    );
    return deps.audit.mutate({
      actor_type: 'system',
      actor_id: 'device-certificate-lifecycle',
      action: 'device_certificate.enroll',
      resource_type: 'device',
      resource_id: request.body.device_id,
      result: 'success',
      source_ip: request.ip,
      details: {
        ca_key_id: 'commissioned-local-ca',
        bootstrap_issued_at: bootstrap.issuedAt,
        bootstrap_expires_at: bootstrap.expiresAt,
        ...(sourceBinding ? {
          source_binding_mode: sourceBinding.mode,
          observed_source_ip: sourceBinding.observedSourceIp,
          expected_source_ip: sourceBinding.expectedSourceIp,
        } : {}),
      },
    }, async (transaction) => {
      const device = await requireActiveDevice(transaction, request.body.device_id);
      const transactionalSourceBinding = requireApprovedDemoEnrollmentSource(
        device,
        request.ip,
        deps.config,
      );
      if (!sameSourceBinding(sourceBinding, transactionalSourceBinding)) {
        throw enrollmentSourceRejected();
      }
      const existing = await transaction.getDeviceTunnelCredential(device.id);
      if (existing) {
        throw new DomainError(
          'DEVICE_CERTIFICATE_ALREADY_ENROLLED',
          'Bootstrap enrollment is unavailable after any certificate credential has been created for this device.',
          409,
        );
      }
      const consumed = await transaction.consumeDeviceBootstrapAuthorization({
        authorization_hash: bootstrap.authorizationHash,
        device_id: bootstrap.deviceId,
        issued_at: bootstrap.issuedAt,
        expires_at: bootstrap.expiresAt,
      });
      if (!consumed) {
        throw new DomainError(
          'BOOTSTRAP_AUTHORIZATION_REPLAYED',
          'The device bootstrap authorization was already consumed or is no longer redeemable.',
          409,
        );
      }
      const issued = await authority.issueDeviceCertificate({
        device,
        csrDer: decodeBase64UrlDer(request.body.csr_der),
        attestation: request.body.attestation,
        operation: 'enrollment',
      });
      return persistIssuedCredential(transaction, device, issued, null);
    });
  });

  app.post<{ Body: DeviceCertificateRenewalBody }>('/device-certificates/renew', {
    schema: { body: DeviceCertificateRenewalBodySchema },
  }, async (request) => {
    const currentThumbprint = normalizeThumbprint(request.body.current_certificate_thumbprint_sha256);
    requirePresentedDeviceCertificate(request, deps, currentThumbprint);
    const device = await requireActiveDevice(deps.store, request.body.device_id);
    requireActiveDeviceCertificate(device);
    const existing = await requireActiveCredential(
      deps.store,
      request.body.device_id,
      currentThumbprint,
    );
    const issued = await requireCertificateAuthority(deps, 'renewal').issueDeviceCertificate({
      device,
      csrDer: decodeBase64UrlDer(request.body.csr_der),
      attestation: request.body.attestation,
      operation: 'renewal',
      currentPublicKeySpkiSha256: existing.public_key_spki_sha256,
    });
    return deps.audit.mutate({
      actor_type: 'system',
      actor_id: 'device-certificate-lifecycle',
      action: 'device_certificate.renew',
      resource_type: 'device',
      resource_id: device.id,
      result: 'success',
      details: { replaced_thumbprint_sha256: existing.certificate_thumbprint_sha256 },
    }, (transaction) => persistIssuedCredential(transaction, device, issued, existing));
  });

  app.post<{ Body: DeviceCertificateRevocationBody }>('/device-certificates/revoke', {
    schema: { body: DeviceCertificateRevocationBodySchema },
  }, async (request, reply) => {
    const certificateThumbprint = normalizeThumbprint(request.body.certificate_thumbprint_sha256);
    requirePresentedDeviceCertificate(request, deps, certificateThumbprint);
    const device = await requireActiveDevice(deps.store, request.body.device_id);
    requireActiveDeviceCertificate(device);
    const credential = await requireActiveCredential(
      deps.store,
      request.body.device_id,
      certificateThumbprint,
    );
    await requireCertificateAuthority(deps, 'revocation');
    await deps.audit.mutate({
      actor_type: 'system',
      actor_id: 'device-certificate-lifecycle',
      action: 'device_certificate.revoke',
      resource_type: 'device',
      resource_id: device.id,
      result: 'success',
      details: {
        reason: request.body.reason,
        certificate_thumbprint_sha256: credential.certificate_thumbprint_sha256,
      },
    }, async (transaction) => {
      const revokedAt = new Date().toISOString();
      const updated = await transaction.upsertDeviceTunnelCredential(device.id, {
        certificate_thumbprint_sha256: credential.certificate_thumbprint_sha256,
        public_key_spki_sha256: credential.public_key_spki_sha256,
        status: 'revoked',
        not_before: credential.not_before,
        not_after: credential.not_after,
        revoked_at: revokedAt,
        expected_version: credential.version,
      });
      if (!updated) {
        throw new DomainError('DEVICE_CERTIFICATE_VERSION_CONFLICT', 'The device certificate credential changed concurrently.', 409);
      }
      await recordCertificateGeneration(transaction, device.id, {
        certificate_serial: device.certificate_serial,
        certificate_thumbprint_sha256: credential.certificate_thumbprint_sha256,
        public_key_spki_sha256: credential.public_key_spki_sha256,
        status: 'revoked',
        not_before: credential.not_before,
        not_after: credential.not_after,
        revoked_at: revokedAt,
      });
      await replaceDeviceCertificateState(transaction, device, {
        certificate_serial: device.certificate_serial,
        certificate_status: 'revoked',
        certificate_not_before: device.certificate_not_before,
        certificate_not_after: device.certificate_not_after,
        certificate_revoked_at: revokedAt,
      });
    });
    return reply.code(204).send();
  });
}

function requireApprovedDemoEnrollmentSource(
  device: Device,
  remoteAddress: string,
  config: AppConfig,
): DemoSourceBinding | null {
  if (device.attributes.onboarding_workflow !== 'lan-demo') return null;
  try {
    return requireDemoSourceBinding({
      expectedSourceIp: device.attributes.ipv4_address,
      observedSourceIp: remoteAddress,
      demoLanCidr: config.demoLanCidr,
      demoSharedNatSourceIp: config.demoSharedNatSourceIp,
    });
  } catch (error) {
    if (error instanceof DomainError && error.code === 'DEMO_SOURCE_REJECTED') {
      throw enrollmentSourceRejected();
    }
    throw error;
  }
}

function sameSourceBinding(
  left: DemoSourceBinding | null,
  right: DemoSourceBinding | null,
): boolean {
  if (!left || !right) return left === right;
  return left.mode === right.mode
    && left.observedSourceIp === right.observedSourceIp
    && left.expectedSourceIp === right.expectedSourceIp;
}

function enrollmentSourceRejected(): DomainError {
  return new DomainError(
    'BOOTSTRAP_ENROLLMENT_SOURCE_REJECTED',
    'Initial certificate enrollment must originate from the approved demo source boundary.',
    403,
  );
}

function requireBootstrapAuthorization(
  request: FastifyRequest,
  configuration: DeviceBootstrapAuthorizationConfiguration | null,
  deviceId: string,
): ReturnType<typeof verifyDeviceBootstrapAuthorization> {
  return verifyDeviceBootstrapAuthorization(
    configuration,
    request.headers.authorization,
    deviceId,
  );
}

async function requireActiveDevice(
  store: ControlPlaneStore,
  deviceId: string,
): Promise<Device> {
  const device = await store.getDevice(deviceId);
  if (!device) {
    throw new DomainError(
      'DEVICE_NOT_REGISTERED',
      'The device is not registered for certificate lifecycle.',
      404,
    );
  }

  if (device.status !== 'active') {
    throw new DomainError(
      'DEVICE_NOT_ACTIVE',
      'The device is not active for certificate lifecycle.',
      403,
    );
  }

  return device;
}

function requireActiveDeviceCertificate(device: Device): void {
  if (
    device.certificate_status !== 'valid' ||
    device.certificate_revoked_at !== null ||
    !hasActiveTimeWindow(
      device.certificate_not_before,
      device.certificate_not_after,
      Date.now(),
    )
  ) {
    throw new DomainError(
      'DEVICE_CERTIFICATE_NOT_ACTIVE',
      'The registered device certificate is absent, malformed, expired, revoked, or not yet valid.',
      403,
    );
  }
}

async function requireActiveCredential(
  store: ControlPlaneStore,
  deviceId: string,
  thumbprint: string,
): Promise<DeviceTunnelCredential> {
  const credential =
    await store.findDeviceTunnelCredentialByThumbprint(thumbprint);
  const nowMs = Date.now();
  if (
    !credential ||
    credential.device_id !== deviceId ||
    credential.status !== 'active' ||
    credential.revoked_at !== null ||
    !hasActiveTimeWindow(credential.not_before, credential.not_after, nowMs)
  ) {
    throw new DomainError(
      'DEVICE_CERTIFICATE_CREDENTIAL_NOT_ACTIVE',
      'The device certificate credential is absent, expired, revoked, or not bound to this device.',
      403,
    );
  }

  return credential;
}

function normalizeThumbprint(value: string): string {
  return value.replaceAll(':', '').toLowerCase();
}

function requireCertificateAuthority(
  deps: DeviceCertificateLifecycleDependencies,
  operation: 'enrollment' | 'renewal' | 'revocation' | 'crl',
): DeviceCertificateAuthority {
  if (!deps.certificateAuthority) {
    throw new DomainError(
      'CERTIFICATE_AUTHORITY_NOT_COMMISSIONED',
      'The device certificate lifecycle API is commissioned, but no issuing CA signer is enabled.',
      503,
      { operation },
    );
  }
  return deps.certificateAuthority;
}

async function collectRevokedDeviceCertificateGenerations(
  store: ControlPlaneStore,
): Promise<DeviceCertificateGeneration[]> {
  const maximumEntries = 100_000;
  // Fetch one bounded statement snapshot. Offset pagination under READ COMMITTED
  // can skip or repeat revocations added during publication, or never terminate
  // if a later page becomes empty. One extra row detects overflow without
  // trusting a count read before the revocation rows.
  const snapshot = await store.listRevokedDeviceCertificateGenerations({
    page: 1, page_size: maximumEntries + 1,
  });
  if (snapshot.items.length > maximumEntries) {
    throw new DomainError(
      'DEVICE_CERTIFICATE_CRL_TOO_LARGE',
      'The revoked device certificate set is too large for one CRL publication.',
      503,
    );
  }
  return snapshot.items;
}

function requirePresentedDeviceCertificate(
  request: FastifyRequest,
  deps: DeviceCertificateLifecycleDependencies,
  expectedThumbprint: string,
): void {
  if (!deps.mtlsProxy) {
    throw new DomainError(
      'DEVICE_CERTIFICATE_LIFECYCLE_MTLS_NOT_COMMISSIONED',
      'Device certificate renewal and revocation require a commissioned mTLS lifecycle boundary.',
      503,
    );
  }
  const presentedThumbprint = peerThumbprint(request, deps.mtlsProxy);
  if (presentedThumbprint !== expectedThumbprint) {
    throw new DomainError(
      'DEVICE_CERTIFICATE_PROOF_MISMATCH',
      'The presented device certificate does not match the requested certificate lifecycle credential.',
      403,
    );
  }
}

function decodeBase64UrlDer(value: string): Buffer {
  return Buffer.from(value, 'base64url');
}

function hasActiveTimeWindow(
  notBefore: string,
  notAfter: string,
  nowMs: number,
): boolean {
  const notBeforeMs = parseFiniteTimestampMs(notBefore);
  const notAfterMs = parseFiniteTimestampMs(notAfter);
  return notBeforeMs !== null
    && notAfterMs !== null
    && notBeforeMs <= nowMs
    && notAfterMs > nowMs;
}

function parseFiniteTimestampMs(value: string): number | null {
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp) ? timestamp : null;
}

async function persistIssuedCredential(
  transaction: ControlPlaneStore,
  device: Device,
  issued: {
    serialNumber: string;
    ikeIdentity: string;
    certificateThumbprintSha256: string;
    publicKeySpkiSha256: string;
    notBefore: string;
    notAfter: string;
    leafCertificateDer: string;
    issuerCertificatesDer: string[];
    attestationVerification?: DeviceEnrollmentAttestationVerification;
  },
  existing: DeviceTunnelCredential | null,
) {
  if (existing) {
    await recordCertificateGeneration(transaction, device.id, {
      certificate_serial: device.certificate_serial,
      certificate_thumbprint_sha256: existing.certificate_thumbprint_sha256,
      public_key_spki_sha256: existing.public_key_spki_sha256,
      status: 'replaced',
      not_before: existing.not_before,
      not_after: existing.not_after,
      revoked_at: new Date().toISOString(),
    });
  }
  const credential = await transaction.upsertDeviceTunnelCredential(device.id, {
    certificate_thumbprint_sha256: issued.certificateThumbprintSha256,
    public_key_spki_sha256: issued.publicKeySpkiSha256,
    status: 'active',
    not_before: issued.notBefore,
    not_after: issued.notAfter,
    revoked_at: null,
    ...(existing ? { expected_version: existing.version } : {}),
  });
  if (!credential) {
    throw new DomainError('DEVICE_CERTIFICATE_VERSION_CONFLICT', 'The device certificate credential changed concurrently.', 409);
  }
  await replaceDeviceCertificateState(transaction, device, {
    certificate_serial: issued.serialNumber,
    certificate_status: 'valid',
    certificate_not_before: issued.notBefore,
    certificate_not_after: issued.notAfter,
    certificate_revoked_at: null,
  });
  await recordCertificateGeneration(transaction, device.id, {
    certificate_serial: issued.serialNumber,
    certificate_thumbprint_sha256: issued.certificateThumbprintSha256,
    public_key_spki_sha256: issued.publicKeySpkiSha256,
    status: 'active',
    not_before: issued.notBefore,
    not_after: issued.notAfter,
    revoked_at: null,
  });
  return {
    leaf_certificate_der: issued.leafCertificateDer,
    issuer_certificates_der: issued.issuerCertificatesDer,
    ike_identity: issued.ikeIdentity,
    ...(issued.attestationVerification
      ? { attestation_verification: issued.attestationVerification }
      : {}),
  };
}

async function recordCertificateGeneration(
  transaction: ControlPlaneStore,
  deviceId: string,
  input: Parameters<ControlPlaneStore['recordDeviceCertificateGeneration']>[1],
): Promise<DeviceCertificateGeneration> {
  const generation = await transaction.recordDeviceCertificateGeneration(deviceId, input);
  if (!generation) {
    throw new DomainError(
      'DEVICE_CERTIFICATE_GENERATION_CONFLICT',
      'The certificate generation history conflicts with another serial or credential.',
      409,
    );
  }
  return generation;
}

async function replaceDeviceCertificateState(
  transaction: ControlPlaneStore,
  device: Device,
  certificateState: Pick<Device, 'certificate_serial' | 'certificate_status' | 'certificate_not_before' | 'certificate_not_after' | 'certificate_revoked_at'>,
): Promise<void> {
  const updated = await transaction.replaceDevice(device.id, {
    external_id: device.external_id,
    hostname: device.hostname,
    serial_number: device.serial_number,
    owner_identity_id: device.owner_identity_id,
    device_group: device.device_group,
    posture_state: device.posture_state,
    status: device.status,
    attributes: device.attributes,
    last_seen_at: device.last_seen_at,
    expected_version: device.version,
    ...certificateState,
  });
  if (!updated) {
    throw new DomainError('DEVICE_VERSION_CONFLICT', 'The device changed concurrently during certificate lifecycle processing.', 409);
  }
}
