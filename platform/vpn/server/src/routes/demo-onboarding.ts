import { createHash, randomBytes } from 'node:crypto';
import { constants as filesystemConstants } from 'node:fs';
import { lstat, open, realpath, type FileHandle } from 'node:fs/promises';
import { isIP } from 'node:net';
import { basename, dirname, extname, join, relative, resolve, sep } from 'node:path';
import { inflateRawSync } from 'node:zlib';
import { Type, type Static } from '@sinclair/typebox';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { AuditService } from '../audit/service.js';
import { deriveCsrfToken, hashOpaqueToken, hashPassword, verifyPassword } from '../auth/crypto.js';
import { decryptMfaSecret, encryptMfaSecret, generateTotpSecret, verifyTotpCode } from '../auth/mfa.js';
import { oneTimeTotpEnrollment } from '../auth/totp-enrollment.js';
import type { AppConfig } from '../config.js';
import { validatePublishedApplicationManifest } from '../domain/application-manifest.js';
import { createRandomCertificateSerialNumber } from '../domain/certificate-serial.js';
import { createDeviceBootstrapAuthorization } from '../domain/device-bootstrap-authorization.js';
import { requireDemoObservedSource } from '../domain/demo-source-binding.js';
import {
  createDeviceBinding,
  createDeviceInstallationCommissioningRecord,
  createDeviceUninstallKeyVerifier,
  generateDeviceUninstallKey,
  type DeviceUninstallKeyVerifier,
} from '../domain/device-installation-release.js';
import { isUsableIpv4HostInCidr } from '../domain/ipv4-cidr.js';
import { validatePolicyForWrite } from '../domain/policy.js';
import { DomainError } from '../errors.js';
import type { AuthGuard } from '../http/auth-guard.js';
import { SESSION_COOKIE } from '../http/auth-guard.js';
import { peerThumbprint } from '../http/mtls-peer.js';
import type { ControlPlaneStore } from '../store/types.js';
import type {
  Application,
  DemoOnboardingSession,
  DemoDeviceInstallationRelease,
  DemoPortalLaunchToken,
  Device,
  DeviceUninstallCredential,
  Identity,
  JsonObject,
  Principal,
} from '../types.js';

const UuidSchema = Type.String({
  pattern: '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$',
});
const DeviceImportSchema = Type.Object({
  hostname: Type.String({ minLength: 1, maxLength: 63, pattern: '^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,61}[A-Za-z0-9])?$' }),
  ipv4_address: Type.String({ format: 'ipv4', maxLength: 15 }),
  mac_address: Type.String({ minLength: 12, maxLength: 17, pattern: '^(?:[A-Fa-f0-9]{2}[:-]){5}[A-Fa-f0-9]{2}$' }),
  label: Type.Optional(Type.String({ minLength: 1, maxLength: 100, pattern: '^[^\\u0000-\\u001F\\u007F]+$' })),
}, { additionalProperties: false });
type DeviceImportBody = Static<typeof DeviceImportSchema>;
const BulkImportSchema = Type.Object({
  devices: Type.Array(DeviceImportSchema, { minItems: 1, maxItems: 100 }),
}, { additionalProperties: false });
type BulkImportBody = Static<typeof BulkImportSchema>;

const IdParamsSchema = Type.Object({ id: UuidSchema }, { additionalProperties: false });
type IdParams = Static<typeof IdParamsSchema>;

const AdoptInventoryDeviceSchema = Type.Object({
  expected_version: Type.Integer({ minimum: 1 }),
  hostname: Type.String({ minLength: 1, maxLength: 63, pattern: '^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,61}[A-Za-z0-9])?$' }),
  ipv4_address: Type.String({ format: 'ipv4', maxLength: 15 }),
  mac_address: Type.String({ minLength: 12, maxLength: 17, pattern: '^(?:[A-Fa-f0-9]{2}[:-]){5}[A-Fa-f0-9]{2}$' }),
}, { additionalProperties: false });
type AdoptInventoryDeviceBody = Static<typeof AdoptInventoryDeviceSchema>;

const PackageBodySchema = Type.Object({
  relative_path: Type.String({ minLength: 1, maxLength: 500, pattern: '^[A-Za-z0-9][A-Za-z0-9._/-]*$' }),
  release_id: UuidSchema,
  binding_sha256: Type.String({ pattern: '^[a-f0-9]{64}$' }),
  uninstall_key_version: Type.Integer({ minimum: 1, maximum: 2_147_483_647 }),
  sha256: Type.String({ pattern: '^[A-Fa-f0-9]{64}$' }),
  size_bytes: Type.Integer({ minimum: 1, maximum: 256 * 1024 * 1024 }),
}, { additionalProperties: false });
type PackageBody = Static<typeof PackageBodySchema>;
const GenericPackageBodySchema = Type.Object({
  relative_path: Type.String({ minLength: 1, maxLength: 500, pattern: '^[A-Za-z0-9][A-Za-z0-9._/-]*$' }),
}, { additionalProperties: false });
type GenericPackageBody = Static<typeof GenericPackageBodySchema>;

const ApplicationGrantSchema = Type.Object({
  name: Type.String({ minLength: 1, maxLength: 100, pattern: '^[^\\u0000-\\u001F\\u007F]+$' }),
  tunnel_visible_ip: Type.String({ format: 'ipv4', maxLength: 15 }),
  port: Type.Integer({ minimum: 1, maximum: 65_535 }),
  backend_ip: Type.String({ format: 'ipv4', maxLength: 15 }),
  backend_port: Type.Integer({ minimum: 1, maximum: 65_535 }),
  user_ids: Type.Array(UuidSchema, { minItems: 1, maxItems: 100, uniqueItems: true }),
  device_ids: Type.Array(UuidSchema, { minItems: 1, maxItems: 100, uniqueItems: true }),
}, { additionalProperties: false });
type ApplicationGrantBody = Static<typeof ApplicationGrantSchema>;

// The presentation topology has one protected listener and one backend. The
// administrator still supplies and confirms the exact tuple, but the API
// refuses values that the local gateway/DNS/backend stack cannot enforce.
// This prevents a catalog card from being published without a real packet
// path behind it.
export const LAN_DEMO_APPLICATION_TOPOLOGY = Object.freeze({
  fqdn: 'restricted-app.campus.internal',
  tunnelVisibleIp: '10.80.0.10',
  listenerPort: 9443,
  backendIp: '10.81.0.10',
  backendPort: 8444,
});

const ActivationSchema = Type.Object({
  activation_code: Type.String({ minLength: 32, maxLength: 128, pattern: '^[A-Za-z0-9_-]+$' }),
}, { additionalProperties: false });
type ActivationBody = Static<typeof ActivationSchema>;

const SignupSchema = Type.Object({
  username: Type.String({ minLength: 3, maxLength: 128, pattern: '^[A-Za-z0-9._@-]+$' }),
  display_name: Type.String({ minLength: 1, maxLength: 200, pattern: '^[^\\u0000-\\u001F\\u007F]+$' }),
  password: Type.String({ minLength: 15, maxLength: 256 }),
}, { additionalProperties: false });
type SignupBody = Static<typeof SignupSchema>;

const TotpConfirmSchema = Type.Object({
  mfa_code: Type.String({ pattern: '^\\d{6}$' }),
}, { additionalProperties: false });
type TotpConfirmBody = Static<typeof TotpConfirmSchema>;

const SigninSchema = Type.Object({
  username: Type.String({ minLength: 1, maxLength: 128 }),
  password: Type.String({ minLength: 1, maxLength: 256 }),
  mfa_code: Type.String({ pattern: '^\\d{6}$' }),
  force_credentials: Type.Optional(Type.Boolean()),
}, { additionalProperties: false });
type SigninBody = Static<typeof SigninSchema>;

const PortalLaunchSchema = Type.Object({
  portal_launch_token: Type.String({ minLength: 32, maxLength: 128, pattern: '^[A-Za-z0-9_-]+$' }),
}, { additionalProperties: false });
type PortalLaunchBody = Static<typeof PortalLaunchSchema>;

const ONBOARDING_COOKIE = 'st_onboarding';
const PORTAL_DEVICE_COOKIE = 'st_portal_device';
const ONBOARDING_TTL_MS = 60 * 60 * 1_000;
const ACTIVATION_TTL_MS = 24 * 60 * 60 * 1_000;
const PORTAL_LAUNCH_TTL_MS = 5 * 60 * 1_000;
const MAX_CLIENT_PACKAGE_BYTES = 256 * 1024 * 1024;
const MAX_RELEASE_MANIFEST_BYTES = 128 * 1024;
const MAX_PRE_ENROLLMENT_METADATA_BYTES = 512 * 1024;
const PACKAGE_HASH_CHUNK_BYTES = 1024 * 1024;
const MAX_ZIP_CENTRAL_DIRECTORY_BYTES = 8 * 1024 * 1024;
const MAX_ZIP_ENTRIES = 4_096;

interface Dependencies {
  config: AppConfig;
  store: ControlPlaneStore;
  audit: AuditService;
  guard: AuthGuard;
}

export async function registerDemoOnboardingRoutes(
  app: FastifyInstance,
  deps: Dependencies,
): Promise<void> {
  app.get('/demo-onboarding/devices', {
    preHandler: deps.guard.authenticate,
  }, async (request) => {
    const administrator = requireDemoAdministrator(request.principal, deps.config);
    return deps.audit.snapshotForPrincipal(administrator, {
      action: 'demo.onboarding.devices.list',
      resource_type: 'device',
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
    }, async (transaction) => {
      const devices = await collectDevices(transaction);
      const lan = requireDemoLan(deps.config);
      const visibleDevices = devices.filter((device) => (
        device.attributes.onboarding_workflow === 'lan-demo'
        || isInventoryOnlyRecordCandidate(device, devices, lan)
      ));
      const resolvedItems = await Promise.all(visibleDevices
        .map(async (device) => {
          if (device.attributes.onboarding_workflow !== 'lan-demo') {
            const credential = await transaction.getDeviceTunnelCredential(device.id);
            const ineligibleReason = credential
              ? 'existing_tunnel_credential' as const
              : inventoryAdoptionIneligibleReason(device);
            return {
              ...device,
              onboarding_eligible: ineligibleReason === null,
              ...(ineligibleReason ? { onboarding_ineligible_reason: ineligibleReason } : {}),
              activation: { state: 'not_issued' as const },
              device_release: { state: 'not_generated' as const },
              uninstall_key: { provisioned: false },
            };
          }
          const [activation, release, uninstallCredential] = await Promise.all([
            transaction.getLatestDemoDeviceActivationCode(device.id),
            transaction.getLatestDemoDeviceInstallationRelease(device.id),
            transaction.getDeviceUninstallCredential(device.id),
          ]);
          return {
            ...device,
            onboarding_eligible: false,
            activation: activationStatus(activation),
            device_release: release
              ? {
                  state: Date.parse(release.bootstrap_expires_at) > Date.now() ? 'ready' : 'expired',
                  generated_at: release.created_at,
                  expires_at: release.bootstrap_expires_at,
                  uninstall_key_version: release.uninstall_credential_version,
                }
              : { state: 'not_generated' },
            uninstall_key: uninstallCredential
              ? { provisioned: true, version: uninstallCredential.version, generated_at: uninstallCredential.updated_at }
              : { provisioned: false },
          };
        }));
      const items = resolvedItems.filter(
        (item): item is NonNullable<(typeof resolvedItems)[number]> => item !== null,
      );
      return { items, total: items.length };
    });
  });

  app.post<{ Body: DeviceImportBody }>('/demo-onboarding/devices', {
    preHandler: deps.guard.authenticate,
    schema: { body: DeviceImportSchema },
  }, async (request, reply) => {
    const administrator = requireDemoAdministrator(request.principal, deps.config);
    const lan = requireDemoLan(deps.config);
    const normalized = normalizeImportDevice(request.body, 0);
    const existing = await collectDevices(deps.store);
    validateBulkInventory([normalized], existing, lan, {
      code: 'DEVICE_CREATE_REJECTED',
      message: 'The computer conflicts with an existing record or uses an IP address outside the configured local network.',
    });
    const created = await deps.audit.mutateForPrincipal(administrator, {
      action: 'demo.onboarding.device.create',
      resource_type: 'device',
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: {
        hostname: normalized.hostname,
        ipv4_address: normalized.ipv4_address,
        lan_cidr: lan.canonical,
        registration_method: 'manual',
      },
    }, async (transaction) => createQuarantinedDemoDevice(transaction, normalized));
    return reply.code(201).send(created);
  });

  app.post<{ Params: IdParams; Body: AdoptInventoryDeviceBody }>('/demo-onboarding/devices/:id/adopt', {
    preHandler: deps.guard.authenticate,
    schema: { params: IdParamsSchema, body: AdoptInventoryDeviceSchema },
  }, async (request) => {
    const administrator = requireDemoAdministrator(request.principal, deps.config);
    const lan = requireDemoLan(deps.config);
    const requestedInventory = normalizeImportDevice({
      hostname: request.body.hostname,
      ipv4_address: request.body.ipv4_address,
      mac_address: request.body.mac_address,
    }, 0);
    return deps.audit.mutateForPrincipal(administrator, {
      action: 'demo.onboarding.device.adopt',
      resource_type: 'device',
      resource_id: request.params.id,
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: {
        expected_version: request.body.expected_version,
        hostname: requestedInventory.hostname,
        ipv4_address: requestedInventory.ipv4_address,
      },
    }, async (transaction) => {
      const current = await requireDevice(transaction, request.params.id);
      if (current.version !== request.body.expected_version) {
        throw new DomainError('DEVICE_VERSION_CONFLICT', 'The computer details changed. Refresh the Computers page and try again.', 409);
      }
      const inventory = inventoryIdentity(current);
      if (
        !inventory
        || inventory.hostname !== requestedInventory.hostname
        || inventory.ipv4_address !== requestedInventory.ipv4_address
        || inventory.mac_address !== requestedInventory.mac_address
      ) {
        throw new DomainError(
          'DEVICE_INVENTORY_MISMATCH',
          'The submitted hostname, IPv4 address, and MAC address must exactly match the current inventory record.',
          409,
        );
      }
      const devices = await collectDevices(transaction);
      if (!isInventoryOnlyRecordCandidate(current, devices, lan)) {
        throw new DomainError(
          'DEVICE_NOT_ADOPTABLE',
          'This record is not an eligible client computer or its name, IP address, or network adapter address is already in use.',
          422,
        );
      }
      const ineligibleReason = inventoryAdoptionIneligibleReason(current);
      if (ineligibleReason === 'control_plane_host') {
        throw new DomainError(
          'DEMO_CONTROL_PLANE_HOST_NOT_ADOPTABLE',
          'This computer hosts the VPN/control plane. Use a separate client PC and do not install the Secure Transmission client here.',
          422,
        );
      }
      if (ineligibleReason !== null) {
        throw new DomainError(
          'DEVICE_CLASSIFICATION_NOT_ADOPTABLE',
          'Only Windows client computers can be prepared from the Computers page.',
          422,
        );
      }
      if (await transaction.getDeviceTunnelCredential(current.id)) {
        throw new DomainError(
          'DEVICE_TUNNEL_CREDENTIAL_EXISTS',
          'This computer is already securely enrolled and cannot be reset through initial setup.',
          409,
        );
      }

      const now = new Date();
      const updated = await transaction.replaceDevice(current.id, {
        external_id: current.external_id,
        hostname: requestedInventory.hostname,
        serial_number: current.serial_number,
        owner_identity_id: current.owner_identity_id,
        device_group: 'demo-onboarding',
        certificate_serial: createRandomCertificateSerialNumber(),
        certificate_status: 'valid',
        certificate_not_before: now.toISOString(),
        certificate_not_after: new Date(now.getTime() + ACTIVATION_TTL_MS).toISOString(),
        certificate_revoked_at: null,
        posture_state: 'unknown',
        status: 'quarantined',
        attributes: {
          ...current.attributes,
          onboarding_workflow: 'lan-demo',
          onboarding_status: 'quarantined',
          ipv4_address: requestedInventory.ipv4_address,
          mac_address: requestedInventory.mac_address,
          label: attributeString(current, 'label') ?? current.hostname,
        },
        last_seen_at: null,
        expected_version: current.version,
      });
      if (!updated) {
        throw new DomainError('DEVICE_VERSION_CONFLICT', 'The computer details changed. Refresh the Computers page and try again.', 409);
      }
      return updated;
    });
  });

  app.post<{ Body: BulkImportBody }>('/demo-onboarding/bulk-import', {
    preHandler: deps.guard.authenticate,
    schema: { body: BulkImportSchema },
  }, async (request, reply) => {
    const administrator = requireDemoAdministrator(request.principal, deps.config);
    const lan = requireDemoLan(deps.config);
    const normalized = request.body.devices.map((device, index) => normalizeImportDevice(device, index));
    const existing = await collectDevices(deps.store);
    validateBulkInventory(normalized, existing, lan);
    const created = await deps.audit.mutateForPrincipal(administrator, {
      action: 'demo.onboarding.devices.bulk_import',
      resource_type: 'device',
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: { device_count: normalized.length, lan_cidr: lan.canonical },
    }, async (transaction) => {
      const records = [];
      for (const device of normalized) {
        records.push(await createQuarantinedDemoDevice(transaction, device));
      }
      return records;
    });
    return reply.code(201).send({ imported: created.length, items: created });
  });

  app.post<{ Params: IdParams }>('/demo-onboarding/devices/:id/approve', {
    preHandler: deps.guard.authenticate,
    schema: { params: IdParamsSchema },
  }, async (request, reply) => {
    const administrator = requireDemoAdministrator(request.principal, deps.config);
    const current = await requireDevice(deps.store, request.params.id);
    if (current.attributes.onboarding_workflow !== 'lan-demo') {
      throw new DomainError('DEMO_ONBOARDING_DEVICE_REQUIRED', 'Add this computer from the Computers page before approving it.', 422);
    }
    const approvedSourceIp = attributeString(current, 'ipv4_address');
    if (!approvedSourceIp || !isUsableIpv4HostInCidr(approvedSourceIp, requireDemoLan(deps.config))) {
      throw new DomainError('DEVICE_INVENTORY_IP_INVALID', 'This computer IP address is not valid on the configured local network.', 422);
    }
    const bootstrapConfiguration = deps.config.deviceCertificateBootstrapAuthorization;
    if (!bootstrapConfiguration) {
      throw new DomainError('DEVICE_BOOTSTRAP_NOT_CONFIGURED', 'Device client commissioning is not configured.', 503);
    }
    const clientCommissioning = createDeviceBootstrapAuthorization(
      bootstrapConfiguration,
      current.id,
      Math.min(86_400, bootstrapConfiguration.maximumLifetimeSeconds),
    );
    const candidateUninstallKey = generateDeviceUninstallKey();
    const candidateUninstallVerifier = createDeviceUninstallKeyVerifier(
      candidateUninstallKey,
      current.id,
    );
    const activationCode = opaqueToken('st_activate');
    const expiresAt = new Date(Date.now() + ACTIVATION_TTL_MS).toISOString();
    const result = await deps.audit.mutateForPrincipal(administrator, {
      action: 'demo.onboarding.device.approve',
      resource_type: 'device',
      resource_id: current.id,
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: {
        approved_source_ip: approvedSourceIp,
        activation_expires_at: expiresAt,
        client_bootstrap_expires_at: clientCommissioning.expiresAt,
      },
    }, async (transaction) => {
      const updated = await transaction.replaceDevice(current.id, {
        external_id: current.external_id,
        hostname: current.hostname,
        serial_number: current.serial_number,
        owner_identity_id: current.owner_identity_id,
        device_group: current.device_group,
        certificate_serial: current.certificate_serial,
        certificate_status: current.certificate_status,
        certificate_not_before: current.certificate_not_before,
        certificate_not_after: current.certificate_not_after,
        certificate_revoked_at: current.certificate_revoked_at,
        posture_state: 'compliant',
        status: 'active',
        attributes: { ...current.attributes, onboarding_status: 'approved' },
        last_seen_at: current.last_seen_at,
        expected_version: current.version,
      });
      if (!updated) throw new DomainError('DEVICE_VERSION_CONFLICT', 'Device changed while approval was running.', 409);
      const activation = await transaction.createDemoDeviceActivationCode({
        device_id: updated.id,
        token_hash: hashOpaqueToken(activationCode, deps.config.sessionSecret),
        approved_source_ip: approvedSourceIp,
        expires_at: expiresAt,
        created_by: administrator.subject,
      });
      let uninstallCredential = await transaction.getDeviceUninstallCredential(updated.id);
      let issuedUninstallKey: string | null = null;
      if (!uninstallCredential) {
        uninstallCredential = await transaction.createDeviceUninstallCredential({
          device_id: updated.id,
          verifier_format: candidateUninstallVerifier.format,
          verifier_iterations: candidateUninstallVerifier.iterations,
          verifier_salt_base64url: candidateUninstallVerifier.salt_base64url,
          verifier_base64url: candidateUninstallVerifier.verifier_base64url,
          generated_by: administrator.subject,
        });
        if (uninstallCredential) issuedUninstallKey = candidateUninstallKey;
        else uninstallCredential = await transaction.getDeviceUninstallCredential(updated.id);
      }
      if (!uninstallCredential) {
        throw new DomainError('UNINSTALL_KEY_GENERATION_FAILED', 'The device uninstall key could not be generated.', 409);
      }
      const binding = createDeviceBinding(updated);
      const release = await transaction.createDemoDeviceInstallationRelease({
        device_id: updated.id,
        expected_device_version: updated.version,
        binding_sha256: binding.digest_sha256,
        uninstall_credential_version: uninstallCredential.version,
        bootstrap_expires_at: clientCommissioning.expiresAt,
        generated_by: administrator.subject,
      });
      if (!release) {
        throw new DomainError('DEVICE_RELEASE_STATE_CHANGED', 'Device state changed while the installation release was generated.', 409);
      }
      return { updated, activation, uninstallCredential, issuedUninstallKey, release };
    });
    reply
      .header('cache-control', 'no-store, max-age=0')
      .header('pragma', 'no-cache');
    return reply.send({
      device: result.updated,
      release_id: result.release.id,
      activation_code: activationCode,
      expires_at: result.activation.expires_at,
      uninstall_key: result.issuedUninstallKey,
      uninstall_key_display_once: result.issuedUninstallKey !== null,
      uninstall_key_version: result.uninstallCredential.version,
      client_commissioning: createDeviceInstallationCommissioningRecord({
        releaseId: result.release.id,
        device: result.updated,
        bootstrapAuthorization: clientCommissioning.authorization,
        expiresAt: clientCommissioning.expiresAt,
        uninstallKeyVerifier: uninstallVerifier(result.uninstallCredential),
      }),
    });
  });

  app.post<{ Params: IdParams }>('/demo-onboarding/devices/:id/release', {
    preHandler: deps.guard.authenticate,
    schema: { params: IdParamsSchema },
  }, async (request, reply) => {
    const administrator = requireDemoAdministrator(request.principal, deps.config);
    const device = await requireActiveDemoDevice(deps.store, request.params.id);
    const binding = createDeviceBinding(device);
    const bootstrapConfiguration = deps.config.deviceCertificateBootstrapAuthorization;
    if (!bootstrapConfiguration) {
      throw new DomainError('DEVICE_BOOTSTRAP_NOT_CONFIGURED', 'Device client commissioning is not configured.', 503);
    }
    const bootstrap = createDeviceBootstrapAuthorization(
      bootstrapConfiguration,
      device.id,
      Math.min(86_400, bootstrapConfiguration.maximumLifetimeSeconds),
    );
    const uninstallKey = generateDeviceUninstallKey();
    const currentCredential = await deps.store.getDeviceUninstallCredential(device.id);
    const nextVersion = (currentCredential?.version ?? 0) + 1;
    const verifier = createDeviceUninstallKeyVerifier(uninstallKey, device.id, nextVersion);
    const result = await deps.audit.mutateForPrincipal(administrator, {
      action: 'demo.onboarding.device_release.generate',
      resource_type: 'device',
      resource_id: device.id,
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: {
        binding_sha256: binding.digest_sha256,
        uninstall_key_version: nextVersion,
        client_bootstrap_expires_at: bootstrap.expiresAt,
      },
    }, async (transaction) => {
      const credential = currentCredential
        ? await transaction.rotateDeviceUninstallCredential({
            device_id: device.id,
            verifier_format: verifier.format,
            verifier_iterations: verifier.iterations,
            verifier_salt_base64url: verifier.salt_base64url,
            verifier_base64url: verifier.verifier_base64url,
            generated_by: administrator.subject,
            expected_version: currentCredential.version,
          })
        : await transaction.createDeviceUninstallCredential({
            device_id: device.id,
            verifier_format: verifier.format,
            verifier_iterations: verifier.iterations,
            verifier_salt_base64url: verifier.salt_base64url,
            verifier_base64url: verifier.verifier_base64url,
            generated_by: administrator.subject,
          });
      if (!credential || credential.version !== nextVersion) {
        throw new DomainError('UNINSTALL_KEY_VERSION_CONFLICT', 'The uninstall key changed; reload the device before generating another release.', 409);
      }
      const release = await transaction.createDemoDeviceInstallationRelease({
        device_id: device.id,
        expected_device_version: device.version,
        binding_sha256: binding.digest_sha256,
        uninstall_credential_version: credential.version,
        bootstrap_expires_at: bootstrap.expiresAt,
        generated_by: administrator.subject,
      });
      if (!release) {
        throw new DomainError('DEVICE_RELEASE_STATE_CHANGED', 'Device state changed while the installation release was generated.', 409);
      }
      return { credential, release };
    });
    reply
      .header('cache-control', 'no-store, max-age=0')
      .header('pragma', 'no-cache');
    return reply.send({
      device_id: device.id,
      release_id: result.release.id,
      uninstall_key: uninstallKey,
      uninstall_key_display_once: true,
      uninstall_key_version: result.credential.version,
      client_commissioning: createDeviceInstallationCommissioningRecord({
        releaseId: result.release.id,
        device,
        bootstrapAuthorization: bootstrap.authorization,
        expiresAt: bootstrap.expiresAt,
        uninstallKeyVerifier: uninstallVerifier(result.credential),
      }),
    });
  });

  app.put<{ Params: IdParams; Body: PackageBody }>('/demo-onboarding/devices/:id/package', {
    preHandler: deps.guard.authenticate,
    schema: { params: IdParamsSchema, body: PackageBodySchema },
  }, async (request) => {
    const administrator = requireDemoAdministrator(request.principal, deps.config);
    const expectedPackageSha256 = request.body.sha256.toLowerCase();
    const inspectedDevice = await requireActiveDemoDevice(deps.store, request.params.id);
    const inspectedRelease = await requireCurrentDeviceInstallationRelease(
      deps.store,
      inspectedDevice,
      {
        releaseId: request.body.release_id,
        bindingSha256: request.body.binding_sha256,
        uninstallKeyVersion: request.body.uninstall_key_version,
      },
    );
    const packageFile = await verifiedPersonalizedPackageFile(
      deps.config,
      request.body.relative_path,
      {
        device: inspectedDevice,
        release: inspectedRelease.release,
        credential: inspectedRelease.credential,
        binding: inspectedRelease.binding,
      },
      {
        sha256: expectedPackageSha256,
        size_bytes: request.body.size_bytes,
      },
    );
    return deps.audit.mutateForPrincipal(administrator, {
      action: 'demo.onboarding.package.register',
      resource_type: 'device',
      resource_id: request.params.id,
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: {
        release_id: request.body.release_id,
        binding_sha256: request.body.binding_sha256,
        uninstall_key_version: request.body.uninstall_key_version,
        filename: packageFile.filename,
        sha256: packageFile.sha256,
        size_bytes: packageFile.sizeBytes,
      },
    }, async (transaction) => {
      const device = await requireActiveDemoDevice(transaction, request.params.id);
      await requireCurrentDeviceInstallationRelease(transaction, device, {
        releaseId: request.body.release_id,
        bindingSha256: request.body.binding_sha256,
        uninstallKeyVersion: request.body.uninstall_key_version,
      });
      const registered = await transaction.upsertDemoClientPackage({
        device_id: device.id,
        release_id: request.body.release_id,
        binding_sha256: request.body.binding_sha256,
        uninstall_credential_version: request.body.uninstall_key_version,
        expected_device_version: device.version,
        filename: packageFile.filename,
        relative_path: request.body.relative_path,
        sha256: packageFile.sha256,
        size_bytes: packageFile.sizeBytes,
        registered_by: administrator.subject,
      });
      if (!registered) {
        throw new DomainError('DEVICE_PACKAGE_RELEASE_STALE', 'Device release state changed while the package was registered.', 409);
      }
      return registered;
    });
  });

  app.get('/demo-onboarding/generic-package', {
    preHandler: deps.guard.authenticate,
  }, async (request) => {
    const administrator = requireDemoAdministrator(request.principal, deps.config);
    return deps.audit.snapshotForPrincipal(administrator, {
      action: 'demo.onboarding.generic_package.read',
      resource_type: 'client_package',
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
    }, async (transaction) => {
      const packageRecord = await transaction.getDemoGenericClientPackage();
      return { registered: packageRecord !== null, package: packageRecord };
    });
  });

  app.put<{ Body: GenericPackageBody }>('/demo-onboarding/generic-package', {
    preHandler: deps.guard.authenticate,
    schema: { body: GenericPackageBodySchema },
  }, async (request) => {
    const administrator = requireDemoAdministrator(request.principal, deps.config);
    const packageFile = await verifiedGenericPackageFile(deps.config, request.body.relative_path);
    return deps.audit.mutateForPrincipal(administrator, {
      action: 'demo.onboarding.generic_package.register',
      resource_type: 'client_package',
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: {
        package_scope: 'generic_windows',
        filename: packageFile.filename,
        sha256: packageFile.sha256,
        size_bytes: packageFile.sizeBytes,
        release_label: packageFile.provenance.releaseLabel,
        release_manifest_sha256: packageFile.provenance.manifestSha256,
      },
    }, (transaction) => transaction.upsertDemoGenericClientPackage({
      filename: packageFile.filename,
      relative_path: request.body.relative_path,
      sha256: packageFile.sha256,
      size_bytes: packageFile.sizeBytes,
      registered_by: administrator.subject,
    }));
  });

  app.post<{ Body: ApplicationGrantBody }>('/demo-onboarding/application-grants', {
    preHandler: deps.guard.authenticate,
    schema: { body: ApplicationGrantSchema },
  }, async (request, reply) => {
    const administrator = requireDemoAdministrator(request.principal, deps.config);
    const lan = requireDemoLan(deps.config);
    requireConfiguredDemoApplicationTuple(request.body);
    if (!isPrivateIpv4Address(request.body.tunnel_visible_ip)) {
      throw new DomainError('DEMO_VIP_NOT_PRIVATE', 'The protected VIP must be a private IPv4 address.', 422);
    }
    if (!isPrivateIpv4Address(request.body.backend_ip)) {
      throw new DomainError('DEMO_BACKEND_NOT_PRIVATE', 'The isolated backend must use a private IPv4 address.', 422);
    }
    if (isUsableIpv4HostInCidr(request.body.tunnel_visible_ip, lan)) {
      throw new DomainError('DEMO_VIP_LAN_COLLISION', 'The protected VIP must not be directly routed on the demo LAN.', 422);
    }
    if (isUsableIpv4HostInCidr(request.body.backend_ip, lan)) {
      throw new DomainError('DEMO_BACKEND_NOT_ISOLATED', 'The backend IP must be isolated from the demo LAN.', 422);
    }
    if (request.body.tunnel_visible_ip === request.body.backend_ip) {
      throw new DomainError('DEMO_BACKEND_VIP_COLLISION', 'The protected VIP and isolated backend IP must differ.', 422);
    }
    const [identities, devices] = await Promise.all([
      Promise.all(request.body.user_ids.map((id) => requireActiveUser(deps.store, id))),
      Promise.all(request.body.device_ids.map((id) => requireActiveDemoDevice(deps.store, id))),
    ]);
    const fqdn = LAN_DEMO_APPLICATION_TOPOLOGY.fqdn;
    const applicationInput = {
      name: request.body.name.trim(),
      fqdn,
      business_owner: administrator.subject,
      technical_owner: administrator.subject,
      criticality: 'medium' as const,
      status: 'published' as const,
      vip_address: request.body.tunnel_visible_ip,
      listener_protocol: 'tcp' as const,
      listener_port: request.body.port,
      backends: [{ name: 'demo-backend', host: request.body.backend_ip, port: request.body.backend_port, protocol: 'https' as const }],
      tls_mode: 'reencrypt' as const,
      certificate_profile: 'demo-server-tls',
      logging_profile: 'full' as const,
      metadata: {
        demo_only: true,
        backend_isolation_required: true,
        architecture_label: 'PQC-grade architecture',
      } as JsonObject,
    };
    validatePublishedApplicationManifest(applicationInput);
    const policyInput = {
      application_id: '',
      name: `${request.body.name.trim()} exact demo grant`,
      description: 'Atomic demo grant scoped to named users, enrolled devices, the tunnel source zone, and the exact application listener.',
      effect: 'allow' as const,
      priority: 500,
      enabled: true,
      principal_mode: 'SELECTED_IDENTITIES' as const,
      allowed_identity_ids: identities.map((identity) => identity.id),
      allowed_user_groups: [],
      allowed_device_ids: devices.map((device) => device.id),
      allowed_device_groups: [],
      allowed_source_zones: [deps.config.tunnelBroker?.sourceZone ?? 'demo-tunnel'],
      required_posture: 'compliant' as const,
      require_mfa: true,
      session_ttl_seconds: 600,
      conditions: {},
    };
    validatePolicyForWrite(policyInput);
    const created = await deps.audit.mutateForPrincipal(administrator, {
      action: 'demo.application_grant.create',
      resource_type: 'application',
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: {
        fqdn,
        vip: request.body.tunnel_visible_ip,
        port: request.body.port,
        identity_count: identities.length,
        device_count: devices.length,
      },
    }, async (transaction) => {
      const existing = await transaction.findApplicationByFqdn(fqdn);
      const application = existing
        ? requireMatchingDemoApplication(existing)
        : await transaction.createApplication(applicationInput);
      const policy = await transaction.createPolicy({ ...policyInput, application_id: application.id });
      return { application, policy, application_created: existing === null };
    });
    return reply.code(201).send(created);
  });

  app.post<{ Body: ActivationBody }>('/access/activate', {
    schema: { body: ActivationSchema },
    config: { rateLimit: { max: 10, timeWindow: '1 minute' } },
  }, async (request, reply) => {
    requireDemoMode(deps.config);
    const source = requireDemoObservedSource({
      observedSourceIp: request.ip,
      demoLanCidr: deps.config.demoLanCidr,
      demoSharedNatSourceIp: deps.config.demoSharedNatSourceIp,
    });
    const sourceIp = source.observedSourceIp;
    const onboardingToken = opaqueToken('st_onboarding');
    let session: DemoOnboardingSession;
    try {
      session = await deps.audit.mutate({
        actor_type: 'anonymous',
        actor_id: 'anonymous',
        action: 'demo.onboarding.activation.redeem',
        resource_type: 'device_activation',
        result: 'success',
        source_ip: sourceIp,
        request_id: request.id,
        details: { observed_source_ip: sourceIp, source_binding_mode: source.mode },
      }, async (transaction) => {
        const redeemed = await transaction.redeemDemoDeviceActivationCode({
          activation_token_hash: hashOpaqueToken(request.body.activation_code, deps.config.sessionSecret),
          source_ip: sourceIp,
          trusted_nat_source: source.mode === 'shared-nat',
          onboarding_token_hash: hashOpaqueToken(onboardingToken, deps.config.sessionSecret),
          onboarding_expires_at: new Date(Date.now() + ONBOARDING_TTL_MS).toISOString(),
        });
        if (!redeemed) {
          throw new DomainError(
            'ACTIVATION_REJECTED',
            'Activation code is invalid, expired, replayed, or not valid from this device source.',
            403,
          );
        }
        return redeemed;
      });
    } catch (error) {
      if (error instanceof DomainError && error.code === 'ACTIVATION_REJECTED') {
        await recordDenied(deps.audit, request, 'demo.onboarding.activation.redeem', 'activation_rejected');
      }
      throw error;
    }
    setRestrictedCookie(reply, ONBOARDING_COOKIE, onboardingToken, deps.config, '/api/v1', ONBOARDING_TTL_MS / 1_000);
    return { activated: true, device_id: session.device_id, expires_at: session.expires_at };
  });

  app.post<{ Body: ActivationBody }>('/access/client-commissioning', {
    schema: { body: ActivationSchema },
    config: { rateLimit: { max: 10, timeWindow: '1 minute' } },
  }, async (request, reply) => {
    requireDemoMode(deps.config);
    const source = requireDemoObservedSource({
      observedSourceIp: request.ip,
      demoLanCidr: deps.config.demoLanCidr,
      demoSharedNatSourceIp: deps.config.demoSharedNatSourceIp,
    });
    const sourceIp = source.observedSourceIp;
    const bootstrapConfiguration = deps.config.deviceCertificateBootstrapAuthorization;
    if (!bootstrapConfiguration) {
      throw new DomainError('DEVICE_BOOTSTRAP_NOT_CONFIGURED', 'Device client commissioning is not configured.', 503);
    }

    let onboarding: DemoOnboardingSession;
    try {
      onboarding = await deps.audit.mutate({
        actor_type: 'anonymous',
        actor_id: 'anonymous',
        action: 'demo.onboarding.client_activation.redeem',
        resource_type: 'device_activation',
        result: 'success',
        source_ip: sourceIp,
        request_id: request.id,
        details: { observed_source_ip: sourceIp, source_binding_mode: source.mode },
      }, async (transaction) => {
        const redeemed = await transaction.redeemDemoClientCommissioning({
          activation_token_hash: hashOpaqueToken(request.body.activation_code, deps.config.sessionSecret),
          source_ip: sourceIp,
          trusted_nat_source: source.mode === 'shared-nat',
        });
        if (!redeemed) {
          throw new DomainError(
            'CLIENT_COMMISSIONING_REJECTED',
            'Client commissioning requires the same valid activation code after password and TOTP signup.',
            403,
          );
        }
        return redeemed;
      });
    } catch (error) {
      if (error instanceof DomainError && error.code === 'CLIENT_COMMISSIONING_REJECTED') {
        await recordDenied(deps.audit, request, 'demo.onboarding.client_activation.redeem', 'commissioning_rejected');
      }
      throw error;
    }

    const lifetimeSeconds = Math.min(600, bootstrapConfiguration.maximumLifetimeSeconds);
    const commissioning = createDeviceBootstrapAuthorization(
      bootstrapConfiguration,
      onboarding.device_id,
      lifetimeSeconds,
    );
    await deps.audit.record({
      actor_type: 'identity',
      actor_id: onboarding.identity_id!,
      action: 'demo.onboarding.client_commissioning.issue',
      resource_type: 'device',
      resource_id: onboarding.device_id,
      result: 'success',
      source_ip: sourceIp,
      request_id: request.id,
      details: { expires_at: commissioning.expiresAt },
    });
    reply
      .header('cache-control', 'no-store, max-age=0')
      .header('pragma', 'no-cache');
    return {
      kind: 'secure-transmission.windows-client.one-time-commissioning.v1',
      commissioning_authorization: commissioning.authorization,
      expires_at: commissioning.expiresAt,
    };
  });

  app.post<{ Body: SignupBody }>('/access/signup', {
    schema: { body: SignupSchema },
    config: { rateLimit: { max: 5, timeWindow: '1 minute' } },
  }, async (request) => {
    requireDemoMode(deps.config);
    const onboarding = await requireOnboardingSession(request, deps);
    if (onboarding.state !== 'activated') {
      throw new DomainError('ONBOARDING_STATE_INVALID', 'Signup is not available for this onboarding session.', 409);
    }
    const passwordHash = await hashPassword(request.body.password);
    const secret = generateTotpSecret();
    const identity = await deps.audit.mutate({
      actor_type: 'anonymous',
      actor_id: 'anonymous',
      action: 'demo.onboarding.signup',
      resource_type: 'identity',
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: { username: request.body.username, device_id: onboarding.device_id },
    }, async (transaction) => {
      const created = await transaction.createIdentity({
        username: request.body.username,
        display_name: request.body.display_name,
        kind: 'user',
        status: 'active',
        groups: [],
        roles: [],
        attributes: { signup_source: 'demo-access', signup_device_id: onboarding.device_id },
        password_hash: passwordHash,
      });
      await transaction.upsertIdentityMfa(created.id, encryptMfaSecret(secret, deps.config.fieldEncryptionKey));
      const updated = await transaction.updateDemoOnboardingSession(onboarding.id, {
        expected_state: 'activated',
        state: 'signup_mfa_pending',
        identity_id: created.id,
      });
      if (!updated) throw new DomainError('ONBOARDING_STATE_CHANGED', 'Onboarding state changed; start again.', 409);
      return created;
    });
    return { identity: publicIdentity(identity), mfa_enrollment: await oneTimeTotpEnrollment(secret, identity.username) };
  });

  app.post<{ Body: TotpConfirmBody }>('/access/totp/confirm', {
    schema: { body: TotpConfirmSchema },
    config: { rateLimit: { max: 10, timeWindow: '1 minute' } },
  }, async (request, reply) => {
    requireDemoMode(deps.config);
    const onboarding = await requireOnboardingSession(request, deps);
    if (onboarding.state !== 'signup_mfa_pending' || !onboarding.identity_id) {
      throw new DomainError('ONBOARDING_STATE_INVALID', 'TOTP confirmation is not available for this onboarding session.', 409);
    }
    const [identity, mfa] = await Promise.all([
      deps.store.findIdentityCredentialById(onboarding.identity_id),
      deps.store.getIdentityMfa(onboarding.identity_id),
    ]);
    if (!identity || !mfa || mfa.confirmed_at) throw new DomainError('ONBOARDING_STATE_INVALID', 'TOTP enrollment state is invalid.', 409);
    const usedStep = totpStep(mfa.encrypted_secret, request.body.mfa_code, deps.config.fieldEncryptionKey);
    if (usedStep === null) {
      await recordDenied(deps.audit, request, 'demo.onboarding.totp.confirm', 'invalid_totp');
      throw new DomainError('MFA_REQUIRED', 'A valid TOTP code is required.', 401);
    }
    const rawSession = opaqueToken('st_session');
    const now = new Date();
    const expiresAt = new Date(now.getTime() + deps.config.sessionTtlSeconds * 1_000).toISOString();
    const session = await deps.audit.mutate({
      actor_type: 'identity',
      actor_id: identity.id,
      action: 'demo.onboarding.totp.confirm',
      resource_type: 'identity',
      resource_id: identity.id,
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: { device_id: onboarding.device_id },
    }, async (transaction) => {
      if (!await transaction.confirmIdentityMfa(identity.id, usedStep)) {
        throw new DomainError('MFA_REPLAYED', 'The TOTP code was already used.', 401);
      }
      const updated = await transaction.updateDemoOnboardingSession(onboarding.id, {
        expected_state: 'signup_mfa_pending',
        state: 'authenticated',
        identity_id: identity.id,
      });
      if (!updated) throw new DomainError('ONBOARDING_STATE_CHANGED', 'Onboarding state changed; sign in again.', 409);
      const created = await transaction.createSession({
        identity_id: identity.id,
        auth_epoch: identity.auth_epoch,
        token_hash: hashOpaqueToken(rawSession, deps.config.sessionSecret),
        roles: [],
        authentication_methods: ['pwd', 'totp'],
        authenticated_at: now.toISOString(),
        mfa_authenticated_at: now.toISOString(),
        admin_device_id: onboarding.device_id,
        expires_at: expiresAt,
        created_ip: request.ip,
        user_agent: userAgent(request),
      });
      if (!created) throw new DomainError('AUTHENTICATION_STATE_CHANGED', 'Identity state changed; sign in again.', 401);
      return created;
    });
    setAuthSessionCookie(reply, rawSession, session.expires_at, deps.config);
    return signedInResponse(identity, session.id, session.expires_at, deps.config);
  });

  app.post<{ Body: SigninBody }>('/access/signin', {
    schema: { body: SigninSchema },
    config: { rateLimit: { max: 10, timeWindow: '1 minute' } },
  }, async (request, reply) => {
    requireDemoMode(deps.config);
    const accessDevice = await requireDemoAccessDevice(request, deps.config, deps.store);
    const identity = await deps.store.findIdentityByUsername(request.body.username);
    const passwordValid = identity?.password_hash ? await verifyPassword(request.body.password, identity.password_hash) : false;
    const mfa = identity ? await deps.store.getIdentityMfa(identity.id) : null;
    const usedStep = mfa?.confirmed_at
      ? totpStep(mfa.encrypted_secret, request.body.mfa_code, deps.config.fieldEncryptionKey)
      : null;
    if (!identity || identity.kind !== 'user' || identity.status !== 'active' || !passwordValid || usedStep === null) {
      if (!identity) await hashPassword(request.body.password);
      await recordDenied(deps.audit, request, 'demo.access.signin', 'invalid_credentials_or_totp');
      throw new DomainError('INVALID_CREDENTIALS', 'Invalid credentials or TOTP code.', 401);
    }
    const rawSession = opaqueToken('st_session');
    const now = new Date();
    const expiresAt = new Date(now.getTime() + Math.min(deps.config.sessionTtlSeconds, 600) * 1_000).toISOString();
    const session = await deps.audit.mutate({
      actor_type: 'identity',
      actor_id: identity.id,
      action: 'demo.access.signin',
      resource_type: 'session',
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: { device_id: accessDevice.id, forced_credentials: request.body.force_credentials === true },
    }, async (transaction) => {
      if (!await transaction.consumeIdentityMfaStep(identity.id, usedStep)) {
        throw new DomainError('MFA_REPLAYED', 'The TOTP code was already used.', 401);
      }
      await transaction.clearLoginFailures(identity.id);
      const created = await transaction.createSession({
        identity_id: identity.id,
        auth_epoch: identity.auth_epoch,
        token_hash: hashOpaqueToken(rawSession, deps.config.sessionSecret),
        roles: identity.roles,
        authentication_methods: ['pwd', 'totp'],
        authenticated_at: now.toISOString(),
        mfa_authenticated_at: now.toISOString(),
        admin_device_id: accessDevice.id,
        expires_at: expiresAt,
        created_ip: request.ip,
        user_agent: userAgent(request),
      });
      if (!created) throw new DomainError('AUTHENTICATION_STATE_CHANGED', 'Identity state changed; sign in again.', 401);
      return created;
    });
    setAuthSessionCookie(reply, rawSession, session.expires_at, deps.config);
    return signedInResponse(identity, session.id, session.expires_at, deps.config);
  });

  app.get('/access/download', {
    preHandler: deps.guard.authenticate,
  }, async (request, reply) => {
    requireDemoMode(deps.config);
    const principal = requireUserSession(request.principal);
    const device = await requireDemoAccessDevice(request, deps.config, deps.store);
    if (principal.admin_device_id !== device.id) {
      await deps.audit.recordForPrincipal(principal, {
        action: 'demo.onboarding.package.download',
        resource_type: 'device',
        resource_id: device.id,
        result: 'denied',
        source_ip: request.ip,
        request_id: request.id,
        details: { reason: 'session_device_mismatch' },
      });
      throw new DomainError(
        'DOWNLOAD_DEVICE_BINDING_REJECTED',
        'The authenticated session is bound to another enrolled device.',
        403,
      );
    }
    const packageRecord = await deps.store.getDemoClientPackage(device.id);
    if (!packageRecord) {
      throw new DomainError(
        'DEVICE_PACKAGE_NOT_READY',
        'No verified Windows client package is registered for this exact device.',
        404,
      );
    }
    if (
      !packageRecord.release_id
      || !packageRecord.binding_sha256
      || packageRecord.uninstall_credential_version === null
      || packageRecord.device_id !== device.id
    ) {
      throw new DomainError(
        'DEVICE_PACKAGE_RELEASE_STALE',
        'The registered package predates release binding and must be regenerated.',
        409,
      );
    }
    await requireCurrentDeviceInstallationRelease(deps.store, device, {
      releaseId: packageRecord.release_id,
      bindingSha256: packageRecord.binding_sha256,
      uninstallKeyVersion: packageRecord.uninstall_credential_version,
    });
    const file = await openVerifiedPackageForDownload(
      deps.config,
      packageRecord.relative_path,
      packageRecord,
      false,
    );
    try {
      await deps.audit.recordForPrincipal(principal, {
        action: 'demo.onboarding.package.download',
        resource_type: 'device',
        resource_id: device.id,
        result: 'success',
        source_ip: request.ip,
        request_id: request.id,
        details: {
          sha256: file.sha256,
          filename: file.filename,
          package_scope: 'device',
        },
      });
      reply
        .type(file.mediaType)
        .header('cache-control', 'private, no-store, max-age=0')
        .header('pragma', 'no-cache')
        .header('content-disposition', `attachment; filename="${file.filename}"`)
        .header('content-length', String(file.sizeBytes))
        .header('x-content-sha256', file.sha256)
        .header('x-client-package-scope', 'device');
      return reply.send(file.stream);
    } catch (error) {
      file.stream.destroy();
      throw error;
    }
  });

  app.post('/client/portal-launch', async (request) => {
    requireDemoMode(deps.config);
    const device = await requireDemoMtlsDevice(request, deps.config, deps.store);
    const token = opaqueToken('st_portal');
    const expiresAt = new Date(Date.now() + PORTAL_LAUNCH_TTL_MS).toISOString();
    await deps.audit.mutate({
      actor_type: 'system',
      actor_id: `device:${device.id}`,
      action: 'demo.portal_launch.issue',
      resource_type: 'device',
      resource_id: device.id,
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
    }, (transaction) => transaction.createDemoPortalLaunchToken({
      token_hash: hashOpaqueToken(token, deps.config.sessionSecret),
      device_id: device.id,
      return_uri: '/access/?prompt=login',
      expires_at: expiresAt,
    }));
    return { portal_uri: `/access/#portal_launch_token=${encodeURIComponent(token)}`, expires_at: expiresAt };
  });

  app.post<{ Body: PortalLaunchBody }>('/access/portal-launch', {
    schema: { body: PortalLaunchSchema },
  }, async (request, reply) => {
    requireDemoMode(deps.config);
    const portalSessionToken = opaqueToken('st_portal_session');
    let launch: DemoPortalLaunchToken;
    try {
      launch = await deps.audit.mutate({
        actor_type: 'anonymous',
        actor_id: 'anonymous',
        action: 'demo.portal_launch.redeem',
        resource_type: 'device',
        result: 'success',
        source_ip: request.ip,
        request_id: request.id,
      }, async (transaction) => {
        const redeemed = await transaction.consumeDemoPortalLaunchToken(
          hashOpaqueToken(request.body.portal_launch_token, deps.config.sessionSecret),
          hashOpaqueToken(portalSessionToken, deps.config.sessionSecret),
        );
        if (!redeemed) {
          throw new DomainError('PORTAL_LAUNCH_REJECTED', 'Portal launch is invalid, expired, or already used.', 403);
        }
        return redeemed;
      });
    } catch (error) {
      if (error instanceof DomainError && error.code === 'PORTAL_LAUNCH_REJECTED') {
        await recordDenied(deps.audit, request, 'demo.portal_launch.redeem', 'portal_launch_rejected');
      }
      throw error;
    }
    setRestrictedCookie(reply, PORTAL_DEVICE_COOKIE, portalSessionToken, deps.config, '/api/v1', PORTAL_LAUNCH_TTL_MS / 1_000);
    return { accepted: true, device_id: launch.device_id, prompt: 'login' };
  });

  app.post('/client/session/signout', async (request, reply) => {
    requireDemoMode(deps.config);
    const device = await requireDemoMtlsDevice(request, deps.config, deps.store);
    const bearer = bearerToken(request);
    const tokenHash = hashOpaqueToken(bearer, deps.config.sessionSecret);
    const token = await deps.store.findDemoOidcAccessTokenByHash(tokenHash);
    if (!token) throw new DomainError('UNAUTHENTICATED', 'An active client authentication session is required.', 401);
    if (token.device_id !== device.id) {
      throw new DomainError(
        'CLIENT_SESSION_DEVICE_MISMATCH',
        'The client authentication session is not bound to this enrolled device.',
        403,
      );
    }
    const principal: Principal = {
      auth_type: 'session', id: token.identity_id, subject: token.identity_id,
      roles: [], permissions: [], session_id: token.client_session_id ?? token.provider_session_id,
    };
    await deps.audit.mutateForPrincipal(principal, {
      action: 'client.session.signout',
      resource_type: 'session',
      resource_id: token.client_session_id ?? token.provider_session_id,
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: { device_id: token.device_id, derived_client_session: token.client_session_id !== null },
    }, async (transaction) => {
      if (token.client_session_id) await transaction.revokeSession(token.client_session_id);
      await transaction.revokeSession(token.provider_session_id);
      await transaction.revokeDemoOidcAccessToken(tokenHash);
    });
    reply.clearCookie(SESSION_COOKIE, { path: '/api/v1', secure: deps.config.cookieSecure, sameSite: 'strict' });
    return { signed_out: true, portal_uri: '/access/?prompt=login' };
  });
}

function requireDemoMode(config: AppConfig): void {
  if (!config.demoBootstrapEnabled || config.env === 'production') {
    throw new DomainError('DEMO_ONBOARDING_DISABLED', 'Computer setup is not enabled on this installation.', 404);
  }
}

function requireDemoAdministrator(principal: Principal | null, config: AppConfig): Principal {
  requireDemoMode(config);
  if (
    !principal
    || principal.auth_type !== 'session'
    || !principal.roles.some((role) => role === 'admin' || role === 'security_admin')
  ) {
    throw new DomainError('ADMIN_SESSION_REQUIRED', 'A named administrator session is required.', 403);
  }
  if (!principal.mfa_authenticated_at) throw new DomainError('MFA_REQUIRED', 'A current administrator MFA session is required.', 403);
  return principal;
}

function requireUserSession(principal: Principal | null): Principal {
  const authenticationMethods = new Set(principal?.authentication_methods ?? []);
  if (
    !principal
    || principal.auth_type !== 'session'
    || !principal.mfa_authenticated_at
    || !principal.admin_device_id
    || principal.roles.length !== 0
    || !authenticationMethods.has('pwd')
    || !authenticationMethods.has('totp')
  ) {
    throw new DomainError(
      'USER_SESSION_REQUIRED',
      'A device-bound non-administrator password and TOTP user session is required.',
      401,
    );
  }
  return principal;
}

function requireDemoLan(config: AppConfig) {
  requireDemoMode(config);
  if (!config.demoLanCidr) throw new DomainError('DEMO_LAN_NOT_CONFIGURED', 'The local computer-import network is not configured.', 503);
  return config.demoLanCidr;
}

function normalizeRemoteIp(value: string): string | null {
  const normalized = value.startsWith('::ffff:') ? value.slice(7) : value;
  return isIP(normalized) === 4 ? normalized : null;
}

function isPrivateIpv4Address(value: string): boolean {
  if (isIP(value) !== 4) return false;
  const [first = 0, second = 0] = value.split('.').map(Number);
  return first === 10
    || (first === 172 && second >= 16 && second <= 31)
    || (first === 192 && second === 168);
}

function normalizeImportDevice(device: Static<typeof DeviceImportSchema>, index: number) {
  const mac = device.mac_address.replaceAll('-', ':').toLowerCase();
  const firstOctet = Number.parseInt(mac.slice(0, 2), 16);
  if (
    (new Set(mac.split(':')).size === 1 && mac.split(':')[0] === '00')
    || (firstOctet & 1) !== 0
  ) {
    throw new DomainError('INVALID_DEVICE_ROW', `Row ${index + 1} contains an unusable MAC address.`, 422);
  }
  return {
    hostname: device.hostname.toLowerCase(),
    ipv4_address: device.ipv4_address,
    mac_address: mac,
    ...(device.label ? { label: device.label.trim() } : {}),
  };
}

interface InventoryIdentity {
  hostname: string;
  ipv4_address: string;
  mac_address: string;
}

function inventoryIdentity(device: Device): InventoryIdentity | null {
  try {
    const binding = createDeviceBinding(device);
    return {
      hostname: binding.hostname,
      ipv4_address: binding.ipv4_address,
      mac_address: binding.mac_address.toLowerCase(),
    };
  } catch {
    return null;
  }
}

function isInventoryOnlyRecordCandidate(
  device: Device,
  devices: Device[],
  lan: NonNullable<AppConfig['demoLanCidr']>,
): boolean {
  if (
    device.attributes.onboarding_workflow !== undefined
    || device.attributes.enrollment_state !== 'certificate-required'
    || !['active', 'quarantined'].includes(device.status)
  ) return false;
  const identity = inventoryIdentity(device);
  if (!identity || !isUsableIpv4HostInCidr(identity.ipv4_address, lan)) return false;
  return !devices.some((other) => {
    if (other.id === device.id) return false;
    const otherHostname = other.hostname.trim().toLowerCase();
    const otherIpv4 = attributeString(other, 'ipv4_address');
    const otherMac = attributeString(other, 'mac_address')
      ?.replaceAll('-', ':')
      .toLowerCase();
    return otherHostname === identity.hostname
      || otherIpv4 === identity.ipv4_address
      || otherMac === identity.mac_address;
  });
}

function inventoryAdoptionIneligibleReason(
  device: Device,
): 'control_plane_host' | 'unsupported_classification' | null {
  const classification = attributeString(device, 'classification')?.trim().toLowerCase();
  if (classification === 'demo-host') return 'control_plane_host';
  return classification === 'endpoint' || classification === 'client'
    ? null
    : 'unsupported_classification';
}

function validateBulkInventory(
  incoming: ReturnType<typeof normalizeImportDevice>[],
  existing: Device[],
  lan: NonNullable<AppConfig['demoLanCidr']>,
  rejection: { code: string; message: string } = {
    code: 'BULK_IMPORT_REJECTED',
    message: 'Some computers conflict with existing records or use an IP address outside the configured local network.',
  },
): void {
  const seenHosts = new Set<string>();
  const seenIps = new Set<string>();
  const seenMacs = new Set<string>();
  const currentHosts = new Set(existing.map((device) => device.hostname.toLowerCase()));
  const currentIps = new Set(existing.map((device) => attributeString(device, 'ipv4_address')).filter(Boolean));
  const currentMacs = new Set(existing.map((device) => attributeString(device, 'mac_address')?.toLowerCase()).filter(Boolean));
  const errors: { row: number; field: string; code: string }[] = [];
  incoming.forEach((device, offset) => {
    const row = offset + 1;
    if (!isUsableIpv4HostInCidr(device.ipv4_address, lan)) errors.push({ row, field: 'ipv4_address', code: 'outside_demo_lan' });
    for (const [field, value, seen, current] of [
      ['hostname', device.hostname, seenHosts, currentHosts],
      ['ipv4_address', device.ipv4_address, seenIps, currentIps],
      ['mac_address', device.mac_address, seenMacs, currentMacs],
    ] as const) {
      if (seen.has(value)) errors.push({ row, field, code: 'duplicate_in_import' });
      if (current.has(value)) errors.push({ row, field, code: 'inventory_conflict' });
      seen.add(value);
    }
  });
  if (errors.length > 0) throw new DomainError(rejection.code, rejection.message, 422, { errors });
}

async function createQuarantinedDemoDevice(
  store: ControlPlaneStore,
  device: ReturnType<typeof normalizeImportDevice>,
): Promise<Device> {
  const now = new Date();
  return store.createDevice({
    external_id: `lan-${device.mac_address.replaceAll(':', '')}`,
    hostname: device.hostname,
    serial_number: null,
    owner_identity_id: null,
    device_group: 'demo-onboarding',
    certificate_serial: createRandomCertificateSerialNumber(),
    certificate_status: 'valid',
    certificate_not_before: now.toISOString(),
    certificate_not_after: new Date(now.getTime() + ACTIVATION_TTL_MS).toISOString(),
    certificate_revoked_at: null,
    posture_state: 'unknown',
    status: 'quarantined',
    attributes: {
      onboarding_workflow: 'lan-demo',
      onboarding_status: 'quarantined',
      ipv4_address: device.ipv4_address,
      mac_address: device.mac_address,
      label: device.label ?? device.hostname,
    },
    last_seen_at: null,
  });
}

async function collectDevices(store: ControlPlaneStore): Promise<Device[]> {
  const first = await store.listDevices({ page: 1, page_size: 500 });
  if (first.total > 100_000) throw new DomainError('DEVICE_INVENTORY_TOO_LARGE', 'The computer registry is too large to display safely.', 503);
  const devices = [...first.items];
  for (let page = 2; devices.length < first.total; page += 1) {
    devices.push(...(await store.listDevices({ page, page_size: 500 })).items);
  }
  return devices;
}

async function requireDevice(store: ControlPlaneStore, id: string): Promise<Device> {
  const device = await store.getDevice(id);
  if (!device) throw new DomainError('DEVICE_NOT_FOUND', 'Device was not found.', 404);
  return device;
}

async function requireActiveDevice(store: ControlPlaneStore, id: string): Promise<Device> {
  const device = await requireDevice(store, id);
  if (device.status !== 'active' || device.posture_state !== 'compliant') {
    throw new DomainError('DEVICE_NOT_ACTIVE', 'Selected devices must be approved and compliant.', 422);
  }
  return device;
}

async function requireActiveDemoDevice(store: ControlPlaneStore, id: string): Promise<Device> {
  const device = await requireActiveDevice(store, id);
  if (device.attributes.onboarding_workflow !== 'lan-demo') {
    throw new DomainError('DEMO_ONBOARDING_DEVICE_REQUIRED', 'Select computers that were added and approved from the Computers page.', 422);
  }
  return device;
}

interface ExpectedDeviceInstallationRelease {
  releaseId: string;
  bindingSha256?: string;
  uninstallKeyVersion?: number;
}

async function requireCurrentDeviceInstallationRelease(
  store: ControlPlaneStore,
  device: Device,
  expected: ExpectedDeviceInstallationRelease,
): Promise<{
  release: DemoDeviceInstallationRelease;
  credential: DeviceUninstallCredential;
  binding: ReturnType<typeof createDeviceBinding>;
}> {
  const binding = createDeviceBinding(device);
  const [release, credential] = await Promise.all([
    store.getLatestDemoDeviceInstallationRelease(device.id),
    store.getDeviceUninstallCredential(device.id),
  ]);
  const bootstrapExpiresAt = release ? Date.parse(release.bootstrap_expires_at) : Number.NaN;
  if (
    !release
    || !credential
    || release.device_id !== device.id
    || release.id !== expected.releaseId
    || release.binding_sha256 !== binding.digest_sha256
    || release.uninstall_credential_version !== credential.version
    || !Number.isFinite(bootstrapExpiresAt)
    || bootstrapExpiresAt <= Date.now()
    || (expected.bindingSha256 !== undefined
      && expected.bindingSha256 !== release.binding_sha256)
    || (expected.uninstallKeyVersion !== undefined
      && expected.uninstallKeyVersion !== release.uninstall_credential_version)
  ) {
    throw new DomainError(
      'DEVICE_PACKAGE_RELEASE_STALE',
      'The package must target the current unexpired release, device binding, and uninstall-key version.',
      409,
    );
  }
  return { release, credential, binding };
}

async function requireActiveUser(store: ControlPlaneStore, id: string): Promise<Identity> {
  const identity = await store.getIdentity(id);
  if (!identity || identity.kind !== 'user' || identity.status !== 'active' || identity.roles.length > 0) {
    throw new DomainError('USER_NOT_ELIGIBLE', 'Selected identities must be active non-administrator users.', 422);
  }
  const mfa = await store.getIdentityMfa(id);
  if (!mfa?.confirmed_at) throw new DomainError('USER_MFA_REQUIRED', 'Selected users must have confirmed TOTP.', 422);
  return identity;
}

function attributeString(device: Device, key: string): string | null {
  const value = device.attributes[key];
  return typeof value === 'string' ? value : null;
}

function activationStatus(value: Awaited<ReturnType<ControlPlaneStore['getLatestDemoDeviceActivationCode']>>) {
  if (!value) return { state: 'not_issued' as const };
  const now = Date.now();
  const state = value.revoked_at ? 'revoked'
    : value.redeemed_at ? 'redeemed'
      : Date.parse(value.expires_at) <= now ? 'expired'
        : 'issued';
  return { state, expires_at: value.expires_at, redeemed_at: value.redeemed_at };
}

function uninstallVerifier(credential: DeviceUninstallCredential): DeviceUninstallKeyVerifier {
  return {
    format: credential.verifier_format,
    iterations: credential.verifier_iterations,
    salt_base64url: credential.verifier_salt_base64url,
    verifier_base64url: credential.verifier_base64url,
    device_id: credential.device_id,
    version: credential.version,
  };
}

function opaqueToken(prefix: string): string {
  return `${prefix}_${randomBytes(32).toString('base64url')}`;
}

export function requireConfiguredDemoApplicationTuple(
  input: Pick<ApplicationGrantBody, 'tunnel_visible_ip' | 'port' | 'backend_ip' | 'backend_port'>,
): void {
  const topology = LAN_DEMO_APPLICATION_TOPOLOGY;
  if (
    input.tunnel_visible_ip !== topology.tunnelVisibleIp
    || input.port !== topology.listenerPort
    || input.backend_ip !== topology.backendIp
    || input.backend_port !== topology.backendPort
  ) {
    throw new DomainError(
      'DEMO_APPLICATION_TOPOLOGY_MISMATCH',
      'The application tuple must match the commissioned single-PC demo gateway and isolated backend.',
      422,
      {
        expected: {
          tunnel_visible_ip: topology.tunnelVisibleIp,
          port: topology.listenerPort,
          backend_ip: topology.backendIp,
          backend_port: topology.backendPort,
          fqdn: topology.fqdn,
        },
      },
    );
  }
}

function requireMatchingDemoApplication(application: Application): Application {
  const topology = LAN_DEMO_APPLICATION_TOPOLOGY;
  const backend = application.backends.length === 1 ? application.backends[0] : null;
  if (
    application.status !== 'published'
    || application.fqdn !== topology.fqdn
    || application.vip_address !== topology.tunnelVisibleIp
    || application.listener_protocol !== 'tcp'
    || application.listener_port !== topology.listenerPort
    || !backend
    || backend.protocol !== 'https'
    || backend.host !== topology.backendIp
    || backend.port !== topology.backendPort
  ) {
    throw new DomainError(
      'DEMO_APPLICATION_TOPOLOGY_CONFLICT',
      'The commissioned demo application exists with a different protected-path topology.',
      409,
    );
  }
  return application;
}

async function requireOnboardingSession(request: FastifyRequest, deps: Dependencies) {
  const raw = request.cookies[ONBOARDING_COOKIE];
  if (!raw) throw new DomainError('ONBOARDING_SESSION_REQUIRED', 'A valid onboarding session is required.', 401);
  const session = await deps.store.findDemoOnboardingSessionByTokenHash(hashOpaqueToken(raw, deps.config.sessionSecret));
  const sourceIp = normalizeRemoteIp(request.ip);
  if (!session || !sourceIp || session.source_ip !== sourceIp) {
    throw new DomainError('ONBOARDING_SESSION_REJECTED', 'Onboarding session is invalid, expired, or bound to another source.', 403);
  }
  return session;
}

export async function requireDemoAccessDevice(
  request: FastifyRequest,
  config: AppConfig,
  store: ControlPlaneStore,
): Promise<Device> {
  const onboardingRaw = request.cookies[ONBOARDING_COOKIE];
  if (onboardingRaw) {
    const onboarding = await store.findDemoOnboardingSessionByTokenHash(hashOpaqueToken(onboardingRaw, config.sessionSecret));
    const sourceIp = normalizeRemoteIp(request.ip);
    if (onboarding && sourceIp === onboarding.source_ip) return requireActiveDevice(store, onboarding.device_id);
  }
  const portalRaw = request.cookies[PORTAL_DEVICE_COOKIE];
  if (portalRaw) {
    const portal = await store.findDemoPortalLaunchTokenByHash(hashOpaqueToken(portalRaw, config.sessionSecret));
    if (portal) return requireActiveDevice(store, portal.device_id);
  }
  return requireDemoMtlsDevice(request, config, store);
}

export async function requireDemoMtlsDevice(
  request: FastifyRequest,
  config: AppConfig,
  store: ControlPlaneStore,
): Promise<Device> {
  if (!config.tunnelBroker) throw new DomainError('DEVICE_MTLS_NOT_CONFIGURED', 'Device certificate access is not configured.', 503);
  const thumbprint = peerThumbprint(request, config.tunnelBroker);
  const credential = await store.findDeviceTunnelCredentialByThumbprint(thumbprint);
  const now = Date.now();
  if (
    !credential
    || credential.status !== 'active'
    || credential.revoked_at
    || !activeTimeWindow(credential.not_before, credential.not_after, now)
  ) {
    throw new DomainError('DEVICE_CERTIFICATE_REJECTED', 'The presented device certificate is not active.', 403);
  }
  const device = await requireActiveDevice(store, credential.device_id);
  if (
    device.attributes.onboarding_workflow !== 'lan-demo'
    || device.certificate_status !== 'valid'
    || device.certificate_revoked_at
    || !activeTimeWindow(device.certificate_not_before, device.certificate_not_after, now)
  ) {
    throw new DomainError('UNLISTED_DEVICE', 'The presented certificate is not bound to an approved demo-onboarding device.', 403);
  }
  return device;
}

function activeTimeWindow(notBefore: string, notAfter: string, now: number): boolean {
  const starts = Date.parse(notBefore);
  const ends = Date.parse(notAfter);
  return Number.isFinite(starts) && Number.isFinite(ends) && starts <= now && now < ends;
}

function totpStep(encryptedSecret: string, code: string, key: string): number | null {
  try { return verifyTotpCode(decryptMfaSecret(encryptedSecret, key), code); } catch { return null; }
}

function publicIdentity(identity: Identity) {
  return { id: identity.id, username: identity.username, display_name: identity.display_name, roles: identity.roles };
}

function setRestrictedCookie(
  reply: FastifyReply,
  name: string,
  value: string,
  config: AppConfig,
  path: string,
  maxAge: number,
): void {
  reply.setCookie(name, value, { httpOnly: true, secure: config.cookieSecure, sameSite: 'strict', path, maxAge });
}

function setAuthSessionCookie(reply: FastifyReply, token: string, expiresAt: string, config: AppConfig): void {
  setRestrictedCookie(reply, SESSION_COOKIE, token, config, '/api/v1', Math.max(1, Math.floor((Date.parse(expiresAt) - Date.now()) / 1_000)));
}

function signedInResponse(identity: Identity, sessionId: string, expiresAt: string, config: AppConfig) {
  return {
    signed_in: true,
    identity: publicIdentity(identity),
    authentication_methods: ['pwd', 'totp'],
    csrf_token: deriveCsrfToken(sessionId, config.sessionSecret),
    expires_at: expiresAt,
    download_available: true,
  };
}

function userAgent(request: FastifyRequest): string | null {
  const value = request.headers['user-agent'];
  return typeof value === 'string' ? value.slice(0, 500) : null;
}

export async function verifiedPackageFile(
  config: AppConfig,
  requestedPath: string,
  expected?: { filename: string; sha256: string; size_bytes: number },
) {
  const inspected = await inspectPackageFile(config, requestedPath, expected, false);
  try {
    return packageMetadata(inspected);
  } finally {
    await inspected.handle.close();
  }
}

interface PersonalizedPackageExpectation {
  device: Device;
  release: DemoDeviceInstallationRelease;
  credential: DeviceUninstallCredential;
  binding: ReturnType<typeof createDeviceBinding>;
}

interface PackageIntegrityExpectation {
  filename?: string;
  sha256: string;
  size_bytes: number;
}

interface ZipEntry {
  name: string;
  flags: number;
  method: number;
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
  centralDirectoryOffset: number;
}

async function verifiedPersonalizedPackageFile(
  config: AppConfig,
  requestedPath: string,
  expected: PersonalizedPackageExpectation,
  packageIntegrity: PackageIntegrityExpectation,
) {
  const inspected = await inspectPackageFile(config, requestedPath, packageIntegrity, false);
  try {
    if (extname(inspected.filename).toLowerCase() !== '.zip') {
      throw personalizedPackageProvenanceError();
    }
    await verifyPersonalizedArchiveProvenance(
      inspected.handle,
      inspected.sizeBytes,
      expected,
    );
    return packageMetadata(inspected);
  } finally {
    await inspected.handle.close();
  }
}

async function verifyPersonalizedArchiveProvenance(
  handle: FileHandle,
  archiveSize: number,
  expected: PersonalizedPackageExpectation,
): Promise<void> {
  try {
    const entries = await readZipEntries(handle, archiveSize);
    const manifestEntry = soleZipEntry(entries, 'release-manifest.json');
    const manifestBytes = await extractZipEntry(
      handle,
      archiveSize,
      manifestEntry,
      MAX_RELEASE_MANIFEST_BYTES,
    );
    const manifest = parseJsonRecord(manifestBytes, 'personalized release manifest');
    if (
      manifest.kind !== 'secure-transmission.windows-client.release.v2'
      || manifest.generic_pre_enrollment !== false
      || manifest.release_id !== expected.release.id
      || manifest.commissioned_device_id !== expected.device.id
      || manifest.commissioned_device_dns_name !== expected.binding.hostname
      || manifest.device_binding_digest_sha256 !== expected.binding.digest_sha256
      || manifest.uninstall_key_version !== expected.credential.version
      || !sameInstant(manifest.bootstrap_expires_at, expected.release.bootstrap_expires_at)
    ) {
      throw personalizedPackageProvenanceError();
    }

    const artifacts = personalizedReleaseArtifactMap(manifest.artifacts);
    const bindingBytes = await verifiedZipArtifact(
      handle,
      archiveSize,
      entries,
      artifacts,
      'metadata/device-install-binding.json',
      16 * 1024,
    );
    const uninstallBytes = await verifiedZipArtifact(
      handle,
      archiveSize,
      entries,
      artifacts,
      'metadata/uninstall-authorization.json',
      16 * 1024,
    );
    const verificationBytes = await verifiedZipArtifact(
      handle,
      archiveSize,
      entries,
      artifacts,
      'metadata/release-verification.json',
      MAX_PRE_ENROLLMENT_METADATA_BYTES,
    );
    const binding = parseJsonRecord(bindingBytes, 'device installation binding');
    const uninstall = parseJsonRecord(uninstallBytes, 'device uninstall authorization');
    const verification = parseJsonRecord(verificationBytes, 'personalized release verification');
    if (
      binding.schemaVersion !== 1
      || binding.kind !== 'secure-transmission.windows-client.device-install-binding.v1'
      || binding.deviceId !== expected.device.id
      || binding.hostname !== expected.binding.hostname
      || binding.ipv4Address !== expected.binding.ipv4_address
      || binding.macAddress !== expected.binding.mac_address
      || binding.digestSha256 !== expected.binding.digest_sha256
      || uninstall.schemaVersion !== 1
      || uninstall.kind !== 'secure-transmission.windows-client.uninstall-authorization.v1'
      || uninstall.deviceId !== expected.device.id
      || uninstall.format !== expected.credential.verifier_format
      || uninstall.iterations !== expected.credential.verifier_iterations
      || uninstall.saltBase64Url !== expected.credential.verifier_salt_base64url
      || uninstall.verifierBase64Url !== expected.credential.verifier_base64url
      || uninstall.version !== expected.credential.version
      || verification.kind !== 'secure-transmission.windows-client.release-verification.v1'
      || verification.generic_pre_enrollment !== false
      || verification.release_id !== expected.release.id
      || verification.device_id !== expected.device.id
      || verification.package_upgrade_code !== expected.device.id.toUpperCase()
      || verification.device_binding_digest_sha256 !== expected.binding.digest_sha256
      || verification.uninstall_key_version !== expected.credential.version
      || !sameInstant(verification.bootstrap_expires_at, expected.release.bootstrap_expires_at)
    ) {
      throw personalizedPackageProvenanceError();
    }
  } catch (error) {
    if (
      error instanceof DomainError
      && error.code === 'DEVICE_PACKAGE_PROVENANCE_REJECTED'
    ) {
      throw error;
    }
    throw personalizedPackageProvenanceError();
  }
}

async function readZipEntries(
  handle: FileHandle,
  archiveSize: number,
): Promise<ZipEntry[]> {
  const tailSize = Math.min(archiveSize, 65_557);
  if (tailSize < 22) throw personalizedPackageProvenanceError();
  const tail = await readExactFileRange(handle, archiveSize - tailSize, tailSize);
  let endOffset = -1;
  for (let offset = tail.length - 22; offset >= 0; offset -= 1) {
    if (
      tail.readUInt32LE(offset) === 0x06054b50
      && offset + 22 + tail.readUInt16LE(offset + 20) === tail.length
    ) {
      endOffset = offset;
      break;
    }
  }
  if (endOffset < 0) throw personalizedPackageProvenanceError();
  const disk = tail.readUInt16LE(endOffset + 4);
  const centralDisk = tail.readUInt16LE(endOffset + 6);
  const diskEntries = tail.readUInt16LE(endOffset + 8);
  const totalEntries = tail.readUInt16LE(endOffset + 10);
  const centralSize = tail.readUInt32LE(endOffset + 12);
  const centralOffset = tail.readUInt32LE(endOffset + 16);
  if (
    disk !== 0
    || centralDisk !== 0
    || diskEntries !== totalEntries
    || totalEntries < 1
    || totalEntries > MAX_ZIP_ENTRIES
    || totalEntries === 0xffff
    || centralSize < 46
    || centralSize > MAX_ZIP_CENTRAL_DIRECTORY_BYTES
    || centralOffset === 0xffffffff
    || centralSize === 0xffffffff
    || centralOffset + centralSize > archiveSize - tailSize + endOffset
  ) {
    throw personalizedPackageProvenanceError();
  }
  const central = await readExactFileRange(handle, centralOffset, centralSize);
  const entries: ZipEntry[] = [];
  const names = new Set<string>();
  let offset = 0;
  for (let index = 0; index < totalEntries; index += 1) {
    if (
      offset + 46 > central.length
      || central.readUInt32LE(offset) !== 0x02014b50
    ) {
      throw personalizedPackageProvenanceError();
    }
    const flags = central.readUInt16LE(offset + 8);
    const method = central.readUInt16LE(offset + 10);
    const compressedSize = central.readUInt32LE(offset + 20);
    const uncompressedSize = central.readUInt32LE(offset + 24);
    const nameLength = central.readUInt16LE(offset + 28);
    const extraLength = central.readUInt16LE(offset + 30);
    const commentLength = central.readUInt16LE(offset + 32);
    const diskStart = central.readUInt16LE(offset + 34);
    const localHeaderOffset = central.readUInt32LE(offset + 42);
    const next = offset + 46 + nameLength + extraLength + commentLength;
    if (
      next > central.length
      || nameLength < 1
      || (flags & 0x0001) !== 0
      || (flags & 0x0040) !== 0
      || (method !== 0 && method !== 8)
      || diskStart !== 0
      || compressedSize === 0xffffffff
      || uncompressedSize === 0xffffffff
      || localHeaderOffset === 0xffffffff
      || localHeaderOffset >= centralOffset
    ) {
      throw personalizedPackageProvenanceError();
    }
    const name = decodeZipName(
      central.subarray(offset + 46, offset + 46 + nameLength),
      flags,
    );
    const normalizedName = normalizeZipEntryName(name);
    const comparisonName = normalizedName.toLowerCase();
    if (names.has(comparisonName)) throw personalizedPackageProvenanceError();
    names.add(comparisonName);
    entries.push({
      name: normalizedName,
      flags,
      method,
      compressedSize,
      uncompressedSize,
      localHeaderOffset,
      centralDirectoryOffset: centralOffset,
    });
    offset = next;
  }
  if (offset !== central.length) throw personalizedPackageProvenanceError();
  return entries;
}

function decodeZipName(bytes: Buffer, flags: number): string {
  if ((flags & 0x0800) === 0) {
    if (bytes.some((value) => value > 0x7f)) {
      throw personalizedPackageProvenanceError();
    }
    return bytes.toString('ascii');
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

function normalizeZipEntryName(value: string): string {
  const normalized = value.replaceAll('\\', '/');
  const withoutDirectoryMarker = normalized.endsWith('/')
    ? normalized.slice(0, -1)
    : normalized;
  const parts = withoutDirectoryMarker.split('/');
  if (
    !withoutDirectoryMarker
    || normalized.startsWith('/')
    || /^[A-Za-z]:/u.test(normalized)
    || value.includes('\0')
    || parts.some((part) => !part || part === '.' || part === '..')
  ) {
    throw personalizedPackageProvenanceError();
  }
  return withoutDirectoryMarker;
}

function soleZipEntry(entries: ZipEntry[], relativePath: string): ZipEntry {
  const normalized = relativePath.replaceAll('\\', '/').toLowerCase();
  const matches = entries.filter((entry) => {
    const candidate = entry.name.toLowerCase();
    return candidate === normalized || candidate.endsWith(`/${normalized}`);
  });
  if (matches.length !== 1) throw personalizedPackageProvenanceError();
  return matches[0]!;
}

async function extractZipEntry(
  handle: FileHandle,
  archiveSize: number,
  entry: ZipEntry,
  maximumBytes: number,
): Promise<Buffer> {
  if (
    entry.uncompressedSize < 1
    || entry.uncompressedSize > maximumBytes
    || entry.compressedSize < 1
    || entry.compressedSize > maximumBytes + 65_536
  ) {
    throw personalizedPackageProvenanceError();
  }
  const local = await readExactFileRange(handle, entry.localHeaderOffset, 30);
  if (local.readUInt32LE(0) !== 0x04034b50) {
    throw personalizedPackageProvenanceError();
  }
  const flags = local.readUInt16LE(6);
  const method = local.readUInt16LE(8);
  const nameLength = local.readUInt16LE(26);
  const extraLength = local.readUInt16LE(28);
  if (flags !== entry.flags || method !== entry.method || nameLength < 1) {
    throw personalizedPackageProvenanceError();
  }
  const nameBytes = await readExactFileRange(
    handle,
    entry.localHeaderOffset + 30,
    nameLength,
  );
  if (normalizeZipEntryName(decodeZipName(nameBytes, flags)) !== entry.name) {
    throw personalizedPackageProvenanceError();
  }
  const dataOffset = entry.localHeaderOffset + 30 + nameLength + extraLength;
  if (
    dataOffset + entry.compressedSize > archiveSize
    || dataOffset + entry.compressedSize > entry.centralDirectoryOffset
  ) {
    throw personalizedPackageProvenanceError();
  }
  const compressed = await readExactFileRange(
    handle,
    dataOffset,
    entry.compressedSize,
  );
  const result = method === 0
    ? compressed
    : inflateRawSync(compressed, { maxOutputLength: maximumBytes });
  if (result.length !== entry.uncompressedSize) {
    throw personalizedPackageProvenanceError();
  }
  return result;
}

async function readExactFileRange(
  handle: FileHandle,
  position: number,
  length: number,
): Promise<Buffer> {
  if (!Number.isSafeInteger(position) || position < 0 || !Number.isSafeInteger(length) || length < 0) {
    throw personalizedPackageProvenanceError();
  }
  const buffer = Buffer.allocUnsafe(length);
  let total = 0;
  while (total < length) {
    const { bytesRead } = await handle.read(
      buffer,
      total,
      length - total,
      position + total,
    );
    if (bytesRead === 0) throw personalizedPackageProvenanceError();
    total += bytesRead;
  }
  return buffer;
}

function personalizedReleaseArtifactMap(
  value: unknown,
): Map<string, ReleaseArtifactRecord> {
  if (!Array.isArray(value) || value.length < 3 || value.length > 128) {
    throw personalizedPackageProvenanceError();
  }
  const result = new Map<string, ReleaseArtifactRecord>();
  for (const item of value) {
    if (!isJsonRecord(item) || typeof item.path !== 'string') {
      throw personalizedPackageProvenanceError();
    }
    const path = item.path.replaceAll('\\', '/');
    if (
      path.startsWith('/')
      || path.split('/').some((part) => !part || part === '.' || part === '..')
      || typeof item.sha256 !== 'string'
      || !/^[a-f0-9]{64}$/u.test(item.sha256)
      || typeof item.bytes !== 'number'
      || !Number.isSafeInteger(item.bytes)
      || item.bytes < 1
      || item.bytes > MAX_CLIENT_PACKAGE_BYTES
      || result.has(path)
    ) {
      throw personalizedPackageProvenanceError();
    }
    result.set(path, { sha256: item.sha256, bytes: item.bytes });
  }
  return result;
}

async function verifiedZipArtifact(
  handle: FileHandle,
  archiveSize: number,
  entries: ZipEntry[],
  artifacts: Map<string, ReleaseArtifactRecord>,
  path: string,
  maximumBytes: number,
): Promise<Buffer> {
  const artifact = artifacts.get(path);
  if (!artifact || artifact.bytes > maximumBytes) {
    throw personalizedPackageProvenanceError();
  }
  const bytes = await extractZipEntry(
    handle,
    archiveSize,
    soleZipEntry(entries, path),
    maximumBytes,
  );
  if (
    bytes.length !== artifact.bytes
    || createHash('sha256').update(bytes).digest('hex') !== artifact.sha256
  ) {
    throw personalizedPackageProvenanceError();
  }
  return bytes;
}

function sameInstant(value: unknown, expected: string): boolean {
  return typeof value === 'string'
    && Number.isFinite(Date.parse(value))
    && Date.parse(value) === Date.parse(expected);
}

function personalizedPackageProvenanceError(): DomainError {
  return new DomainError(
    'DEVICE_PACKAGE_PROVENANCE_REJECTED',
    'The personalized package does not match the current device release provenance.',
    409,
  );
}

export async function verifiedGenericPackageFile(
  config: AppConfig,
  requestedPath: string,
  expected?: { filename: string; sha256: string; size_bytes: number },
) {
  const inspected = await inspectPackageFile(config, requestedPath, expected, true);
  try {
    const provenance = inspected.provenance;
    if (!provenance) throw genericPackageProvenanceError();
    return { ...packageMetadata(inspected), provenance };
  } finally {
    await inspected.handle.close();
  }
}

async function openVerifiedPackageForDownload(
  config: AppConfig,
  requestedPath: string,
  expected: { filename: string; sha256: string; size_bytes: number },
  requireGenericProvenance: boolean,
) {
  const inspected = await inspectPackageFile(
    config,
    requestedPath,
    expected,
    requireGenericProvenance,
  );
  const stream = inspected.handle.createReadStream({
    autoClose: true,
    start: 0,
    end: inspected.sizeBytes - 1,
    highWaterMark: PACKAGE_HASH_CHUNK_BYTES,
  });
  return { ...packageMetadata(inspected), stream, provenance: inspected.provenance };
}

interface InspectedPackageFile {
  handle: FileHandle;
  canonicalRoot: string;
  canonicalFile: string;
  filename: string;
  sha256: string;
  sizeBytes: number;
  mediaType: string;
  provenance?: GenericPackageProvenance;
}

interface GenericPackageProvenance {
  releaseLabel: string;
  manifestSha256: string;
}

function packageMetadata(file: InspectedPackageFile) {
  return {
    filename: file.filename,
    sha256: file.sha256,
    sizeBytes: file.sizeBytes,
    mediaType: file.mediaType,
  };
}

async function inspectPackageFile(
  config: AppConfig,
  requestedPath: string,
  expected: PackageIntegrityExpectation | undefined,
  requireGenericProvenance: boolean,
): Promise<InspectedPackageFile> {
  const root = config.demoClientDownloadRoot;
  if (!root) throw new DomainError('CLIENT_PACKAGE_ROOT_NOT_CONFIGURED', 'Client package storage is not configured.', 503);
  if (requestedPath.split(/[\\/]/u).includes('..')) {
    throw new DomainError('PACKAGE_PATH_REJECTED', 'Client package paths cannot contain parent-directory segments.', 422);
  }
  const rootPath = resolve(root);
  const filePath = resolve(rootPath, requestedPath);
  const inside = relative(rootPath, filePath);
  if (!inside || inside.startsWith(`..${sep}`) || inside === '..' || resolve(rootPath, inside) !== filePath) {
    throw new DomainError('PACKAGE_PATH_REJECTED', 'Client package path is outside the registered package root.', 422);
  }
  const [canonicalRoot, canonicalFile] = await Promise.all([
    realpath(rootPath).catch(() => null),
    realpath(filePath).catch(() => null),
  ]);
  if (!canonicalRoot || !canonicalFile) {
    throw new DomainError('CLIENT_PACKAGE_NOT_READY', 'Registered client package is not available.', 404);
  }
  const canonicalInside = relative(canonicalRoot, canonicalFile);
  if (
    !canonicalInside
    || canonicalInside.startsWith(`..${sep}`)
    || canonicalInside === '..'
    || resolve(canonicalRoot, canonicalInside) !== canonicalFile
  ) {
    throw new DomainError('PACKAGE_PATH_REJECTED', 'Client package path leaves the registered package root.', 422);
  }
  const metadata = await lstat(filePath).catch(() => null);
  const extension = extname(filePath).toLowerCase();
  const filename = basename(filePath);
  if (
    !metadata?.isFile()
    || metadata.isSymbolicLink()
    || !Number.isSafeInteger(metadata.size)
    || metadata.size <= 0
    || metadata.size > MAX_CLIENT_PACKAGE_BYTES
    || !['.zip', '.msi'].includes(extension)
  ) {
    throw new DomainError('CLIENT_PACKAGE_NOT_READY', 'Registered client package is not a regular file.', 404);
  }
  if (filename.includes('..')) {
    throw new DomainError('PACKAGE_PATH_REJECTED', 'Client package filenames cannot contain consecutive dots.', 422);
  }
  if (expected && (
    (expected.filename !== undefined && expected.filename !== filename)
    || expected.size_bytes !== metadata.size
  )) {
    throw new DomainError('CLIENT_PACKAGE_INTEGRITY_REJECTED', 'Registered client package integrity no longer matches.', 409);
  }
  const noFollow = typeof filesystemConstants.O_NOFOLLOW === 'number'
    ? filesystemConstants.O_NOFOLLOW
    : 0;
  const handle = await open(canonicalFile, filesystemConstants.O_RDONLY | noFollow)
    .catch(() => null);
  if (!handle) {
    throw new DomainError('CLIENT_PACKAGE_NOT_READY', 'Registered client package could not be opened safely.', 404);
  }
  try {
    const opened = await handle.stat();
    if (
      !opened.isFile()
      || opened.dev !== metadata.dev
      || opened.ino !== metadata.ino
      || opened.size !== metadata.size
      || !Number.isSafeInteger(opened.size)
      || opened.size <= 0
      || opened.size > MAX_CLIENT_PACKAGE_BYTES
    ) {
      throw new DomainError('CLIENT_PACKAGE_INTEGRITY_REJECTED', 'Client package changed while it was being opened.', 409);
    }
    const sha256 = await hashOpenFile(handle, opened.size, MAX_CLIENT_PACKAGE_BYTES);
    const afterHash = await handle.stat();
    if (!sameFileSnapshot(opened, afterHash)) {
      throw new DomainError('CLIENT_PACKAGE_INTEGRITY_REJECTED', 'Client package changed while its integrity was verified.', 409);
    }
    if (expected && expected.sha256.toLowerCase() !== sha256) {
      throw new DomainError('CLIENT_PACKAGE_INTEGRITY_REJECTED', 'Registered client package integrity no longer matches.', 409);
    }
    const base: InspectedPackageFile = {
      handle,
      canonicalRoot,
      canonicalFile,
      filename,
      sha256,
      sizeBytes: opened.size,
      mediaType: extension === '.zip' ? 'application/zip' : 'application/octet-stream',
    };
    if (!requireGenericProvenance) return base;
    return {
      ...base,
      provenance: await verifyGenericPackageProvenance(base),
    };
  } catch (error) {
    await handle.close();
    throw error;
  }
}

async function hashOpenFile(handle: FileHandle, expectedSize: number, maximumSize: number): Promise<string> {
  const hash = createHash('sha256');
  let total = 0;
  const buffer = Buffer.allocUnsafe(Math.min(PACKAGE_HASH_CHUNK_BYTES, expectedSize));
  while (total < expectedSize) {
    const requested = Math.min(buffer.length, expectedSize - total);
    const { bytesRead } = await handle.read(buffer, 0, requested, total);
    if (bytesRead === 0) break;
    total += bytesRead;
    if (total > maximumSize || total > expectedSize) {
      throw new DomainError('CLIENT_PACKAGE_NOT_READY', 'Client package exceeds the supported size.', 404);
    }
    hash.update(buffer.subarray(0, bytesRead));
  }
  if (total !== expectedSize) {
    throw new DomainError('CLIENT_PACKAGE_INTEGRITY_REJECTED', 'Client package size changed during integrity verification.', 409);
  }
  return hash.digest('hex');
}

function sameFileSnapshot(left: Awaited<ReturnType<FileHandle['stat']>>, right: Awaited<ReturnType<FileHandle['stat']>>): boolean {
  return left.dev === right.dev
    && left.ino === right.ino
    && left.size === right.size
    && left.mtimeMs === right.mtimeMs
    && left.ctimeMs === right.ctimeMs;
}

async function verifyGenericPackageProvenance(
  file: Pick<InspectedPackageFile, 'canonicalRoot' | 'canonicalFile' | 'filename' | 'sha256' | 'sizeBytes'>,
): Promise<GenericPackageProvenance> {
  if (file.filename !== 'SecureTransmission.Client.Installer.msi') {
    throw genericPackageProvenanceError();
  }
  const releaseRoot = await findGenericReleaseRoot(file.canonicalRoot, file.canonicalFile);
  const releaseDirectoryName = basename(releaseRoot);
  const releaseDirectoryMatch = /^windows-client-(\d+\.\d+\.\d+-generic-\d{8}T\d{6}Z)$/u.exec(releaseDirectoryName);
  if (!releaseDirectoryMatch?.[1]) throw genericPackageProvenanceError();

  const manifestFile = await readVerifiedMetadataFile(
    file.canonicalRoot,
    join(releaseRoot, 'release-manifest.json'),
    undefined,
    MAX_RELEASE_MANIFEST_BYTES,
  );
  const manifest = parseJsonRecord(manifestFile.bytes, 'generic release manifest');
  const releaseLabel = releaseDirectoryMatch[1];
  if (
    manifest.kind !== 'secure-transmission.windows-client.release.v2'
    || manifest.release_label !== releaseLabel
    || manifest.generic_pre_enrollment !== true
    || manifest.helper_performs_tpm_enrollment !== true
    || manifest.service_start_suppressed_in_msi !== false
    || typeof manifest.product_version !== 'string'
    || !/^\d+\.\d+\.\d+$/u.test(manifest.product_version)
    || typeof manifest.compiled_payload_set_sha256 !== 'string'
    || !/^[a-f0-9]{64}$/u.test(manifest.compiled_payload_set_sha256)
    || typeof manifest.local_dev_publisher_sha256 !== 'string'
    || !/^[A-Fa-f0-9]{64}$/u.test(manifest.local_dev_publisher_sha256)
    || hasOwn(manifest, 'commissioned_device_id')
    || hasOwn(manifest, 'commissioned_device_dns_name')
    || hasOwn(manifest, 'bootstrap_expires_at')
  ) {
    throw genericPackageProvenanceError();
  }

  const artifacts = releaseArtifactMap(manifest.artifacts);
  const msiPath = 'installer/SecureTransmission.Client.Installer.msi';
  const preEnrollmentPath = 'metadata/pre-enrollment.json';
  const verificationPath = 'metadata/release-verification.json';
  const requiredPaths = [
    msiPath,
    preEnrollmentPath,
    verificationPath,
    'metadata/Activate-GenericWindowsClient.ps1',
    'metadata/installer-evidence.json',
    'metadata/local-dev-code-signing.cer',
  ];
  if (requiredPaths.some((path) => !artifacts.has(path))) throw genericPackageProvenanceError();
  if ([...artifacts.keys()].some((path) => /(?:^|\/)(?:local-bootstrap-authorization\.txt|local-enrollment\.json|client-service\.json)$/iu.test(path))) {
    throw genericPackageProvenanceError();
  }
  const msi = artifacts.get(msiPath)!;
  const actualRelativePath = relative(releaseRoot, file.canonicalFile).split(sep).join('/');
  if (
    actualRelativePath !== msiPath
    || msi.sha256 !== file.sha256
    || msi.bytes !== file.sizeBytes
  ) {
    throw genericPackageProvenanceError();
  }
  for (const requiredPath of requiredPaths.slice(3)) {
    await readVerifiedMetadataFile(
      file.canonicalRoot,
      join(releaseRoot, ...requiredPath.split('/')),
      artifacts.get(requiredPath)!,
      MAX_PRE_ENROLLMENT_METADATA_BYTES,
    );
  }

  const preEnrollment = artifacts.get(preEnrollmentPath)!;
  const preEnrollmentFile = await readVerifiedMetadataFile(
    file.canonicalRoot,
    join(releaseRoot, ...preEnrollmentPath.split('/')),
    preEnrollment,
    MAX_PRE_ENROLLMENT_METADATA_BYTES,
  );
  const preEnrollmentRecord = parseJsonRecord(preEnrollmentFile.bytes, 'generic pre-enrollment metadata');
  if (
    preEnrollmentRecord.schemaVersion !== 1
    || preEnrollmentRecord.kind !== 'secure-transmission.windows-client.generic-pre-enrollment.v1'
    || containsForbiddenCommissioningMaterial(preEnrollmentRecord)
    || !hasValidGenericPreEnrollmentCollectionShapes(preEnrollmentRecord)
  ) {
    throw genericPackageProvenanceError();
  }

  const verification = artifacts.get(verificationPath)!;
  const verificationFile = await readVerifiedMetadataFile(
    file.canonicalRoot,
    join(releaseRoot, ...verificationPath.split('/')),
    verification,
    MAX_PRE_ENROLLMENT_METADATA_BYTES,
  );
  const verificationRecord = parseJsonRecord(verificationFile.bytes, 'generic release verification');
  if (
    verificationRecord.kind !== 'secure-transmission.windows-client.release-verification.v1'
    || verificationRecord.product_version !== manifest.product_version
    || verificationRecord.compiled_payload_set_sha256 !== manifest.compiled_payload_set_sha256
    || verificationRecord.generic_pre_enrollment !== true
    || verificationRecord.msi_administrative_extraction !== 'pass'
    || verificationRecord.forbidden_openvpn_dns_placeholder_or_secret_payloads !== 0
    || !hasValidGenericCommissioningAssurance(
      manifest,
      preEnrollmentRecord,
      verificationRecord,
    )
    || !hasValidMsiAuthenticodeRecord(
      verificationRecord.authenticode,
      file.sha256,
      manifest.local_dev_publisher_sha256,
    )
  ) {
    throw genericPackageProvenanceError();
  }
  return { releaseLabel, manifestSha256: manifestFile.sha256 };
}

function hasValidGenericCommissioningAssurance(
  manifest: Record<string, unknown>,
  preEnrollment: Record<string, unknown>,
  verification: Record<string, unknown>,
): boolean {
  const mode = preEnrollment.commissioningAssuranceMode;
  if (
    (mode !== 'raVerified' && mode !== 'demoLocalCaHardwareKey')
    || manifest.commissioning_assurance_mode !== mode
    || verification.commissioning_assurance_mode !== mode
  ) {
    return false;
  }

  if (mode === 'demoLocalCaHardwareKey') {
    return !hasOwn(preEnrollment, 'expectedRaVerifierKeyId')
      && !hasOwn(manifest, 'expected_ra_verifier_key_id')
      && !hasOwn(verification, 'expected_ra_verifier_key_id');
  }

  const expectedKeyId = preEnrollment.expectedRaVerifierKeyId;
  return typeof expectedKeyId === 'string'
    && /^[A-Za-z0-9][A-Za-z0-9._:-]{1,99}$/u.test(expectedKeyId)
    && manifest.expected_ra_verifier_key_id === expectedKeyId
    && verification.expected_ra_verifier_key_id === expectedKeyId;
}

async function findGenericReleaseRoot(canonicalRoot: string, canonicalFile: string): Promise<string> {
  let candidate = dirname(canonicalFile);
  for (let depth = 0; depth < 8; depth += 1) {
    if (!pathIsInside(canonicalRoot, candidate)) break;
    const manifest = join(candidate, 'release-manifest.json');
    const metadata = await lstat(manifest).catch(() => null);
    if (metadata?.isFile() && !metadata.isSymbolicLink()) return candidate;
    if (candidate === canonicalRoot) break;
    candidate = dirname(candidate);
  }
  throw genericPackageProvenanceError();
}

interface ReleaseArtifactRecord {
  sha256: string;
  bytes: number;
}

function releaseArtifactMap(value: unknown): Map<string, ReleaseArtifactRecord> {
  if (!Array.isArray(value) || value.length < 6 || value.length > 64) {
    throw genericPackageProvenanceError();
  }
  const result = new Map<string, ReleaseArtifactRecord>();
  for (const item of value) {
    if (!isJsonRecord(item)) throw genericPackageProvenanceError();
    const artifactPath = typeof item.path === 'string' ? item.path.replaceAll('\\', '/') : '';
    if (
      !artifactPath
      || artifactPath.startsWith('/')
      || artifactPath.split('/').some((part) => !part || part === '.' || part === '..')
      || !/^[A-Za-z0-9][A-Za-z0-9._/-]*$/u.test(artifactPath)
      || typeof item.sha256 !== 'string'
      || !/^[a-f0-9]{64}$/u.test(item.sha256)
      || typeof item.bytes !== 'number'
      || !Number.isSafeInteger(item.bytes)
      || item.bytes <= 0
      || item.bytes > MAX_CLIENT_PACKAGE_BYTES
      || result.has(artifactPath)
    ) {
      throw genericPackageProvenanceError();
    }
    result.set(artifactPath, { sha256: item.sha256, bytes: item.bytes });
  }
  return result;
}

async function readVerifiedMetadataFile(
  canonicalRoot: string,
  requestedPath: string,
  expected: ReleaseArtifactRecord | undefined,
  maximumBytes: number,
): Promise<{ bytes: Buffer; sha256: string }> {
  const canonicalFile = await realpath(requestedPath).catch(() => null);
  const linkMetadata = await lstat(requestedPath).catch(() => null);
  if (
    !canonicalFile
    || !pathIsInside(canonicalRoot, canonicalFile)
    || !linkMetadata?.isFile()
    || linkMetadata.isSymbolicLink()
    || !Number.isSafeInteger(linkMetadata.size)
    || linkMetadata.size <= 0
    || linkMetadata.size > maximumBytes
    || (expected && expected.bytes !== linkMetadata.size)
  ) {
    throw genericPackageProvenanceError();
  }
  const noFollow = typeof filesystemConstants.O_NOFOLLOW === 'number'
    ? filesystemConstants.O_NOFOLLOW
    : 0;
  const handle = await open(canonicalFile, filesystemConstants.O_RDONLY | noFollow)
    .catch(() => null);
  if (!handle) throw genericPackageProvenanceError();
  try {
    const opened = await handle.stat();
    if (
      !opened.isFile()
      || opened.dev !== linkMetadata.dev
      || opened.ino !== linkMetadata.ino
      || opened.size !== linkMetadata.size
    ) {
      throw genericPackageProvenanceError();
    }
    const chunks: Buffer[] = [];
    let total = 0;
    const hash = createHash('sha256');
    const buffer = Buffer.allocUnsafe(Math.min(64 * 1024, opened.size));
    while (total < opened.size) {
      const requested = Math.min(buffer.length, opened.size - total);
      const { bytesRead } = await handle.read(buffer, 0, requested, total);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maximumBytes || total > opened.size) throw genericPackageProvenanceError();
      const copy = Buffer.from(buffer.subarray(0, bytesRead));
      chunks.push(copy);
      hash.update(copy);
    }
    const afterRead = await handle.stat();
    const sha256 = hash.digest('hex');
    if (
      total !== opened.size
      || !sameFileSnapshot(opened, afterRead)
      || (expected && expected.sha256 !== sha256)
    ) {
      throw genericPackageProvenanceError();
    }
    return { bytes: Buffer.concat(chunks, total), sha256 };
  } finally {
    await handle.close();
  }
}

function parseJsonRecord(bytes: Buffer, _label: string): Record<string, unknown> {
  try {
    const parsed: unknown = JSON.parse(bytes.toString('utf8'));
    if (!isJsonRecord(parsed)) throw genericPackageProvenanceError();
    return parsed;
  } catch (error) {
    if (error instanceof DomainError) throw error;
    throw genericPackageProvenanceError();
  }
}

function isJsonRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function hasOwn(value: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(value, key);
}

function containsForbiddenCommissioningMaterial(value: unknown): boolean {
  if (Array.isArray(value)) return value.some(containsForbiddenCommissioningMaterial);
  if (!isJsonRecord(value)) return false;
  const forbidden = new Set([
    'activationcode',
    'activation_code',
    'bootstrapauthorization',
    'bootstrap_authorization',
    'deviceid',
    'device_id',
    'interactivesessions',
    'interactive_sessions',
    'machinecertificate',
  ]);
  return Object.entries(value).some(([key, child]) => (
    forbidden.has(key.toLowerCase()) || containsForbiddenCommissioningMaterial(child)
  ));
}

function hasValidGenericPreEnrollmentCollectionShapes(
  preEnrollment: Record<string, unknown>,
): boolean {
  const preNetwork = preEnrollment.preEnrollmentNetworkPolicy;
  const template = preEnrollment.commissionedConfigurationTemplate;
  if (!isJsonRecord(preNetwork) || !isJsonRecord(template)) return false;
  const commissionedNetwork = template.networkPolicy;
  if (!isJsonRecord(commissionedNetwork)) return false;

  const requiredPreNetworkArrays = [
    preNetwork.controlEndpoints,
    preNetwork.bootstrapDnsEndpoints,
    preNetwork.applicationPaths,
  ];
  const requiredCommissionedArrays = [
    commissionedNetwork.tunnelGatewayEndpoints,
    commissionedNetwork.controlEndpoints,
    commissionedNetwork.bootstrapDnsEndpoints,
    commissionedNetwork.applicationPaths,
    commissionedNetwork.protectedNetworks,
    commissionedNetwork.protectedDnsServers,
    template.executableInventory,
  ];
  return requiredPreNetworkArrays.every((value) => Array.isArray(value) && value.length > 0)
    && requiredCommissionedArrays.every((value) => Array.isArray(value) && value.length > 0);
}

function hasValidMsiAuthenticodeRecord(value: unknown, sha256: string, publisherSha256: unknown): boolean {
  if (!Array.isArray(value) || typeof publisherSha256 !== 'string') return false;
  const matches = value.filter((item) => (
    isJsonRecord(item)
    && item.path === 'SecureTransmission.Client.Installer.msi'
    && item.status === 'Valid'
    && typeof item.signer_sha256 === 'string'
    && item.signer_sha256.toLowerCase() === publisherSha256.toLowerCase()
    && item.file_sha256 === sha256
  ));
  return matches.length === 1;
}

function pathIsInside(root: string, candidate: string): boolean {
  const inside = relative(root, candidate);
  return inside === '' || (
    inside !== '..'
    && !inside.startsWith(`..${sep}`)
    && resolve(root, inside) === candidate
  );
}

function genericPackageProvenanceError(): DomainError {
  return new DomainError(
    'GENERIC_PACKAGE_PROVENANCE_REJECTED',
    'The generic client must be the manifest-bound signed MSI from a generic pre-enrollment release.',
    409,
  );
}

function bearerToken(request: FastifyRequest): string {
  const authorization = request.headers.authorization;
  const match = typeof authorization === 'string' ? /^Bearer ([A-Za-z0-9._-]{64,4096})$/u.exec(authorization) : null;
  if (!match?.[1]) throw new DomainError('UNAUTHENTICATED', 'An OIDC access token is required.', 401);
  return match[1];
}

async function recordDenied(
  audit: AuditService,
  request: FastifyRequest,
  action: string,
  reason: string,
): Promise<void> {
  await audit.record({
    actor_type: 'anonymous', actor_id: 'anonymous', action,
    resource_type: 'demo_onboarding', result: 'denied', source_ip: request.ip,
    request_id: request.id, details: { reason },
  });
}
