import type { FastifyInstance, FastifyRequest } from 'fastify';
import { toString as qrToString } from 'qrcode';
import { hashPassword } from '../auth/crypto.js';
import {
  encryptMfaSecret,
  generateTotpSecret,
  totpUri,
} from '../auth/mfa.js';
import { areKnownRoles, hasPermission } from '../auth/rbac.js';
import type { AuditService } from '../audit/service.js';
import { DomainError } from '../errors.js';
import type { AuthGuard } from '../http/auth-guard.js';
import {
  CreateApplicationBodySchema,
  CreateChangeRequestBodySchema,
  CreateDeviceBodySchema,
  CreateIdentityBodySchema,
  CreatePolicyBodySchema,
  IdParamsSchema,
  PageQuerySchema,
  PolicyListQuerySchema,
  RevokeDeviceBodySchema,
  TransitionChangeRequestBodySchema,
  UpdateApplicationBodySchema,
  UpdateDeviceBodySchema,
  UpdateIdentityBodySchema,
  UpdatePolicyBodySchema,
  pageRequest,
  type CreateApplicationBody,
  type CreateChangeRequestBody,
  type CreateDeviceBody,
  type CreateIdentityBody,
  type CreatePolicyBody,
  type IdParams,
  type PageQuery,
  type PolicyListQuery,
  type RevokeDeviceBody,
  type TransitionChangeRequestBody,
  type UpdateApplicationBody,
  type UpdateDeviceBody,
  type UpdateIdentityBody,
  type UpdatePolicyBody,
} from '../schemas.js';
import type { ControlPlaneStore, CreatePolicyInput } from '../store/types.js';
import type { Application, ChangeRequest, Device, Identity, JsonObject, JsonValue, Policy, Principal } from '../types.js';
import { validatePolicyForWrite } from '../domain/policy.js';
import { validatePublishedApplicationManifest } from '../domain/application-manifest.js';
import { normalizeCertificateSerialNumber } from '../domain/certificate-serial.js';
import { canonicalJson } from '../audit/canonical.js';

interface Dependencies {
  store: ControlPlaneStore;
  audit: AuditService;
  guard: AuthGuard;
  fieldEncryptionKey: string;
}

const MAX_PRIVILEGED_MFA_AGE_MS = 8 * 60 * 60 * 1000;
const MFA_METHODS = new Set(['otp', 'totp', 'webauthn', 'smartcard']);

type FreshMfaSessionPrincipal = Principal & {
  auth_type: 'session';
  session_id: string;
  authentication_methods: string[];
  mfa_authenticated_at: string;
};

export function normalizeCreatePolicyBody(body: CreatePolicyBody): CreatePolicyInput {
  const { change_request_id: _changeRequestId, ...policyFields } = body;
  const hasIdentities = body.allowed_identity_ids.length > 0;
  const hasGroups = body.allowed_user_groups.length > 0;
  let principalMode = body.principal_mode;
  if (!principalMode) {
    if (hasIdentities && hasGroups) {
      throw new DomainError(
        'PRINCIPAL_MODE_REQUIRED',
        'principal_mode is required when both identity and group selectors are supplied because legacy AND semantics cannot be safely inferred',
        422,
      );
    }
    if (hasIdentities) principalMode = 'SELECTED_IDENTITIES';
    else if (hasGroups) principalMode = 'SELECTED_GROUPS';
    else if (body.effect === 'deny') principalMode = 'ANY_AUTHENTICATED_ON_DEVICE';
    else {
      throw new DomainError(
        'PRINCIPAL_MODE_REQUIRED',
        'principal_mode must explicitly be ANY_AUTHENTICATED_ON_DEVICE for an allow policy with no user selectors',
        422,
      );
    }
  }
  return {
    ...policyFields,
    principal_mode: principalMode,
    allowed_device_ids: body.allowed_device_ids ?? [],
  };
}

function principal(request: FastifyRequest): Principal {
  if (!request.principal) throw new DomainError('UNAUTHENTICATED', 'Authentication required', 401);
  return request.principal;
}

function requireAdminSession(request: FastifyRequest): Principal {
  const actor = principal(request);
  if (actor.auth_type !== 'session' || !actor.roles.includes('admin')) {
    throw new DomainError('ADMIN_SESSION_REQUIRED', 'A named administrator session is required', 403);
  }
  return actor;
}

function requireFreshMfaSession(actor: Principal): FreshMfaSessionPrincipal {
  if (
    actor.auth_type !== 'session'
    || !actor.session_id
    || !Array.isArray(actor.authentication_methods)
    || !actor.mfa_authenticated_at
    || !actor.authentication_methods.some((method) => MFA_METHODS.has(method))
  ) {
    throw new DomainError('MFA_SESSION_REQUIRED', 'A current named user session with MFA is required', 403);
  }
  const mfaTime = new Date(actor.mfa_authenticated_at);
  if (!Number.isFinite(mfaTime.getTime()) || Date.now() - mfaTime.getTime() > MAX_PRIVILEGED_MFA_AGE_MS) {
    throw new DomainError('MFA_FRESHNESS_REQUIRED', 'MFA is too old; authenticate again', 403);
  }
  return actor as FreshMfaSessionPrincipal;
}

function requireFreshPrivilegedSession(request: FastifyRequest): FreshMfaSessionPrincipal {
  const actor = principal(request);
  if (actor.auth_type !== 'session') {
    throw new DomainError('HUMAN_APPROVAL_REQUIRED', 'A named privileged user session is required', 403);
  }
  return requireFreshMfaSession(actor);
}

function requireFreshAdminSession(request: FastifyRequest): FreshMfaSessionPrincipal {
  return requireFreshMfaSession(requireAdminSession(request));
}

function publicIdentity(identity: Identity): Identity {
  return {
    id: identity.id,
    username: identity.username,
    display_name: identity.display_name,
    kind: identity.kind,
    status: identity.status,
    groups: identity.groups,
    roles: identity.roles,
    attributes: identity.attributes,
    version: identity.version,
    created_at: identity.created_at,
    updated_at: identity.updated_at,
  };
}

function notFound(resource: string): never { throw new DomainError('NOT_FOUND', `${resource} not found`, 404); }
function conflict(): never { throw new DomainError('VERSION_CONFLICT', 'Resource was modified by another request', 409); }

function canonicalCertificateSerial(value: string): string {
  const normalized = normalizeCertificateSerialNumber(value);
  if (normalized === null) {
    throw new DomainError('CERTIFICATE_SERIAL_INVALID', 'Certificate serial must be a hexadecimal value', 422);
  }
  return normalized;
}

function parseFiniteTimestampMs(value: string): number | null {
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp) ? timestamp : null;
}

export function validateCertificate(device: Pick<Device, 'certificate_status' | 'certificate_not_before' | 'certificate_not_after' | 'certificate_revoked_at'>): void {
  const notBeforeMs = parseFiniteTimestampMs(device.certificate_not_before);
  const notAfterMs = parseFiniteTimestampMs(device.certificate_not_after);
  const revokedAtMs = device.certificate_revoked_at === null
    ? null
    : parseFiniteTimestampMs(device.certificate_revoked_at);
  if (notBeforeMs === null || notAfterMs === null || (device.certificate_revoked_at !== null && revokedAtMs === null)) {
    throw new DomainError('INVALID_CERTIFICATE_WINDOW', 'Certificate validity timestamps must be well-formed finite instants', 422);
  }
  if (notAfterMs <= notBeforeMs) {
    throw new DomainError('INVALID_CERTIFICATE_WINDOW', 'Certificate expiry must be after its not-before time', 422);
  }
  if ((device.certificate_status === 'revoked') !== (device.certificate_revoked_at !== null)) {
    throw new DomainError('INVALID_CERTIFICATE_STATE', 'Revoked certificates require certificate_revoked_at; valid certificates must not set it', 422);
  }
}

const applicationTransitions: Readonly<Record<Application['status'], readonly Application['status'][]>> = {
  draft: ['security_review', 'retired'],
  security_review: ['network_review', 'draft', 'retired'],
  network_review: ['approved', 'security_review', 'retired'],
  approved: ['published', 'network_review', 'retired'],
  published: ['suspended', 'retired'],
  suspended: ['published', 'retired'],
  retired: [],
};

function canEditApplication(actor: Principal, current: Application, target: Application): boolean {
  if (actor.roles.includes('admin')) return true;
  if (target.status !== current.status) {
    if (current.status === 'draft' && target.status === 'security_review') return actor.roles.includes('app_admin');
    if (current.status === 'security_review' && target.status === 'network_review') return actor.roles.includes('security_admin');
    if (current.status === 'network_review' && target.status === 'approved') return actor.roles.includes('network_admin');
    if (current.status === 'published' && target.status === 'suspended') return actor.roles.includes('security_admin');
    return false;
  }
  if (current.status === 'draft') return actor.roles.includes('app_admin');
  if (current.status === 'security_review') return actor.roles.includes('security_admin');
  if (['network_review', 'approved'].includes(current.status)) return actor.roles.includes('network_admin');
  return false;
}

const changeTransitions: Readonly<Record<ChangeRequest['status'], readonly ChangeRequest['status'][]>> = {
  draft: ['submitted'], submitted: ['approved', 'rejected'], approved: [], rejected: [], applied: [], rolled_back: [],
};

function hasExternalApprovalEvidence(change: ChangeRequest): boolean {
  return Boolean(change.external_change_id && change.evidence_sha256 && /^[a-f0-9]{64}$/u.test(change.evidence_sha256));
}

export function validateApplicationChangeApproval(change: ChangeRequest, applicationId: string, requestedPatch: JsonObject, now = new Date()): void {
  const windowOpen = change.implementation_start !== null && change.implementation_end !== null
    && now >= new Date(change.implementation_start) && now < new Date(change.implementation_end);
  if (change.status !== 'approved' || change.resource_type !== 'application' || change.resource_id !== applicationId
    || !change.approved_by || change.approved_by === change.requested_by || !windowOpen || !hasExternalApprovalEvidence(change)
    || canonicalJson(change.proposed_change) !== canonicalJson(requestedPatch)) {
    throw new DomainError('APPROVED_CHANGE_REQUIRED', 'Change request is not an applicable, current, independently approved exact change', 409);
  }
}

export function validatePolicyChangeApproval(change: ChangeRequest, policyId: string, requestedPatch: JsonObject, now = new Date()): void {
  const windowOpen = change.implementation_start !== null && change.implementation_end !== null
    && now >= new Date(change.implementation_start) && now < new Date(change.implementation_end);
  if (change.status !== 'approved' || change.resource_type !== 'policy' || change.resource_id !== policyId
    || !change.approved_by || change.approved_by === change.requested_by || !windowOpen || !hasExternalApprovalEvidence(change)
    || canonicalJson(change.proposed_change) !== canonicalJson(requestedPatch)) {
    throw new DomainError('APPROVED_CHANGE_REQUIRED', 'Change request is not an applicable, current, independently approved exact policy change', 409);
  }
}

export async function registerRegistryRoutes(app: FastifyInstance, deps: Dependencies): Promise<void> {
  app.get<{ Querystring: PageQuery }>('/identities', { preHandler: deps.guard.require('registry:read'), schema: { querystring: PageQuerySchema } },
    async (request) => {
      const page = await deps.store.listIdentities(pageRequest(request.query));
      return { ...page, items: page.items.map(publicIdentity) };
    });
  app.get<{ Params: IdParams }>('/identities/:id', { preHandler: deps.guard.require('registry:read'), schema: { params: IdParamsSchema } }, async (request) => {
    const value = await deps.store.getIdentity(request.params.id); return value ? publicIdentity(value) : notFound('Identity');
  });
  app.post<{ Body: CreateIdentityBody }>('/identities', { preHandler: deps.guard.require('identities:write'), schema: { body: CreateIdentityBodySchema } }, async (request, reply) => {
    const actor = requireFreshAdminSession(request);
    if (!areKnownRoles(request.body.roles) && request.body.roles.length > 0) throw new DomainError('INVALID_ROLES', 'One or more roles are not recognized', 422);
    if (request.body.provision_totp && (request.body.kind !== 'user' || !request.body.password || request.body.status !== 'active')) {
      throw new DomainError(
        'INVALID_MFA_PROVISIONING',
        'Initial TOTP provisioning requires an active user with a local password',
        422,
      );
    }
    const passwordHash = request.body.password ? await hashPassword(request.body.password) : undefined;
    const totpSecret = request.body.provision_totp ? generateTotpSecret() : null;
    const enrollmentUri = totpSecret ? totpUri(totpSecret, request.body.username) : null;
    const qrSvg = enrollmentUri
      ? await qrToString(enrollmentUri, {
        type: 'svg',
        errorCorrectionLevel: 'M',
        margin: 2,
        width: 256,
      })
      : null;
    const created = await deps.audit.mutateForPrincipal(actor, {
      action: 'identity.create', resource_type: 'identity', result: 'success', source_ip: request.ip, request_id: request.id,
      details: { username: request.body.username, totp_provisioned: totpSecret !== null },
    }, async (transaction) => {
      const identity = await transaction.createIdentity({
        username: request.body.username, display_name: request.body.display_name, kind: request.body.kind, status: request.body.status,
        groups: request.body.groups, roles: request.body.roles, attributes: request.body.attributes as JsonObject,
        ...(passwordHash ? { password_hash: passwordHash } : {}),
      });
      if (totpSecret) {
        await transaction.upsertIdentityMfa(
          identity.id,
          encryptMfaSecret(totpSecret, deps.fieldEncryptionKey),
        );
        const baselineStep = Math.max(0, Math.floor(Date.now() / 1_000 / 30) - 1);
        if (!await transaction.confirmIdentityMfa(identity.id, baselineStep)) {
          throw new Error('Unable to activate initial TOTP enrollment');
        }
      }
      return identity;
    });
    return reply.code(201).send({
      ...publicIdentity(created),
      ...(enrollmentUri && qrSvg ? {
        mfa_enrollment: {
          otpauth_uri: enrollmentUri,
          qr_code_data_uri: `data:image/svg+xml;base64,${Buffer.from(qrSvg, 'utf8').toString('base64')}`,
          algorithm: 'SHA1',
          digits: 6,
          period_seconds: 30,
        },
      } : {}),
    });
  });
  app.patch<{ Params: IdParams; Body: UpdateIdentityBody }>('/identities/:id', {
    preHandler: deps.guard.require('identities:write'), schema: { params: IdParamsSchema, body: UpdateIdentityBodySchema },
  }, async (request) => {
    const actor = requireFreshAdminSession(request); const current = await deps.store.getIdentity(request.params.id); if (!current) notFound('Identity');
    const roles = request.body.roles ?? current.roles;
    if (!areKnownRoles(roles) && roles.length > 0) throw new DomainError('INVALID_ROLES', 'One or more roles are not recognized', 422);
    const passwordHash = request.body.password ? await hashPassword(request.body.password) : undefined;
    const result = await deps.audit.mutateForPrincipal(actor, {
      action: 'identity.update', resource_type: 'identity', resource_id: current.id, result: 'success', source_ip: request.ip, request_id: request.id,
    }, async (transaction) => {
      const invalidateSessions = (request.body.status !== undefined && request.body.status !== current.status)
        || (request.body.roles !== undefined && JSON.stringify(roles) !== JSON.stringify(current.roles))
        || passwordHash !== undefined;
      const removingLastAdmin = current.roles.includes('admin') && (current.status === 'active')
        && (request.body.status !== undefined && request.body.status !== 'active' || !roles.includes('admin'));
      if (removingLastAdmin && !await transaction.hasOtherActiveAdmin(current.id)) {
        throw new DomainError('LAST_ADMIN_REQUIRED', 'The last active administrator cannot be disabled or demoted', 409);
      }
      const updated = await transaction.replaceIdentity(current.id, {
        username: request.body.username ?? current.username, display_name: request.body.display_name ?? current.display_name,
        kind: request.body.kind ?? current.kind, status: request.body.status ?? current.status,
        groups: request.body.groups ?? current.groups, roles, attributes: (request.body.attributes ?? current.attributes) as JsonObject,
        expected_version: request.body.expected_version, invalidate_sessions: invalidateSessions,
        ...(passwordHash ? { password_hash: passwordHash } : {}),
      });
      if (!updated) conflict();
      if (updated.status !== 'active' || passwordHash || JSON.stringify(updated.roles) !== JSON.stringify(current.roles)) {
        await transaction.revokeAllIdentitySessions(updated.id);
      }
      return updated;
    });
    return publicIdentity(result);
  });

  app.get<{ Querystring: PageQuery }>('/devices', { preHandler: deps.guard.require('registry:read'), schema: { querystring: PageQuerySchema } },
    (request) => deps.store.listDevices(pageRequest(request.query)));
  app.get<{ Params: IdParams }>('/devices/:id', { preHandler: deps.guard.require('registry:read'), schema: { params: IdParamsSchema } }, async (request) => {
    const value = await deps.store.getDevice(request.params.id); return value ?? notFound('Device');
  });
  app.post<{ Body: CreateDeviceBody }>('/devices', { preHandler: deps.guard.require('devices:write'), schema: { body: CreateDeviceBodySchema } }, async (request, reply) => {
    const actor = requireFreshPrivilegedSession(request); validateCertificate(request.body);
    const certificateSerial = canonicalCertificateSerial(request.body.certificate_serial);
    const created = await deps.audit.mutateForPrincipal(actor, {
      action: 'device.create', resource_type: 'device', result: 'success', source_ip: request.ip, request_id: request.id,
      details: { external_id: request.body.external_id, certificate_serial: certificateSerial },
    }, (transaction) => transaction.createDevice({
      ...request.body,
      certificate_serial: certificateSerial,
      attributes: request.body.attributes as JsonObject,
    }));
    return reply.code(201).send(created);
  });
  app.patch<{ Params: IdParams; Body: UpdateDeviceBody }>('/devices/:id', {
    preHandler: deps.guard.require('devices:write'), schema: { params: IdParamsSchema, body: UpdateDeviceBodySchema },
  }, async (request) => {
    const actor = requireFreshPrivilegedSession(request); const current = await deps.store.getDevice(request.params.id); if (!current) notFound('Device');
    const merged: Device = {
      ...current,
      ...request.body,
      certificate_serial: canonicalCertificateSerial(request.body.certificate_serial ?? current.certificate_serial),
      attributes: (request.body.attributes ?? current.attributes) as JsonObject,
    };
    const certificateWasRevoked = current.certificate_status === 'revoked' || current.certificate_revoked_at !== null;
    const revokedCertificateChanged = certificateWasRevoked && (
      merged.certificate_serial !== canonicalCertificateSerial(current.certificate_serial)
      || merged.certificate_status !== current.certificate_status
      || merged.certificate_not_before !== current.certificate_not_before
      || merged.certificate_not_after !== current.certificate_not_after
      || merged.certificate_revoked_at !== current.certificate_revoked_at
    );
    if (revokedCertificateChanged || (certificateWasRevoked && merged.status === 'active')) {
      throw new DomainError(
        'CERTIFICATE_REVOCATION_IRREVERSIBLE',
        'A revoked device certificate and its CRL record are immutable and cannot be activated or replaced by an edit. Re-enroll the computer with a new key, certificate, and registry record.',
        409,
      );
    }
    validateCertificate(merged);
    const enrolledCredential = await deps.store.getDeviceTunnelCredential(current.id);
    const certificateLifecycleChanged = (
      merged.certificate_serial !== canonicalCertificateSerial(current.certificate_serial)
      || merged.certificate_status !== current.certificate_status
      || merged.certificate_not_before !== current.certificate_not_before
      || merged.certificate_not_after !== current.certificate_not_after
      || merged.certificate_revoked_at !== current.certificate_revoked_at
    );
    if (certificateLifecycleChanged && (
      enrolledCredential !== null
      || request.body.certificate_status !== undefined
      || request.body.certificate_revoked_at !== undefined
    )) {
      throw new DomainError(
        'CERTIFICATE_LIFECYCLE_ENDPOINT_REQUIRED',
        'An enrolled certificate can be renewed or revoked only through the certificate lifecycle endpoints.',
        409,
      );
    }
    const updated = await deps.audit.mutateForPrincipal(actor, {
      action: 'device.update', resource_type: 'device', resource_id: current.id, result: 'success', source_ip: request.ip, request_id: request.id,
      details: { certificate_serial: merged.certificate_serial, status: merged.status, certificate_status: merged.certificate_status },
    }, (transaction) => transaction.replaceDevice(current.id, {
      external_id: merged.external_id, hostname: merged.hostname, serial_number: merged.serial_number, owner_identity_id: merged.owner_identity_id,
      device_group: merged.device_group, certificate_serial: merged.certificate_serial, certificate_status: merged.certificate_status,
      certificate_not_before: merged.certificate_not_before, certificate_not_after: merged.certificate_not_after,
      certificate_revoked_at: merged.certificate_revoked_at, posture_state: merged.posture_state, status: merged.status,
      attributes: merged.attributes, last_seen_at: merged.last_seen_at, expected_version: request.body.expected_version,
    }));
    return updated ?? conflict();
  });

  app.post<{ Params: IdParams; Body: RevokeDeviceBody }>('/devices/:id/revoke', {
    preHandler: deps.guard.require('devices:write'), schema: { params: IdParamsSchema, body: RevokeDeviceBodySchema },
  }, async (request) => {
    const actor = requireFreshPrivilegedSession(request);
    return deps.audit.mutateForPrincipal(actor, {
      action: 'device.security_revoke', resource_type: 'device', resource_id: request.params.id, result: 'success',
      source_ip: request.ip, request_id: request.id, details: { reason: request.body.reason },
    }, async (transaction) => {
      const current = await transaction.getDevice(request.params.id);
      if (!current) notFound('Device');
      if (current.version !== request.body.expected_version) conflict();
      if (current.certificate_status === 'revoked' || current.certificate_revoked_at !== null) {
        throw new DomainError(
          'CERTIFICATE_ALREADY_REVOKED',
          'This certificate is already permanently revoked. Re-enroll the computer to issue a new credential.',
          409,
        );
      }

      const revokedAt = new Date().toISOString();
      const credential = await transaction.getDeviceTunnelCredential(current.id);
      if (credential && credential.status === 'active') {
        const revokedCredential = await transaction.upsertDeviceTunnelCredential(current.id, {
          certificate_thumbprint_sha256: credential.certificate_thumbprint_sha256,
          public_key_spki_sha256: credential.public_key_spki_sha256,
          status: 'revoked',
          not_before: credential.not_before,
          not_after: credential.not_after,
          revoked_at: revokedAt,
          expected_version: credential.version,
        });
        if (!revokedCredential) {
          throw new DomainError(
            'DEVICE_CERTIFICATE_VERSION_CONFLICT',
            'The device certificate credential changed concurrently. Refresh and try again.',
            409,
          );
        }
      }

      const historyCredential = credential?.status === 'active' ? credential : null;
      const generation = await transaction.recordDeviceCertificateGeneration(current.id, {
        certificate_serial: canonicalCertificateSerial(current.certificate_serial),
        certificate_thumbprint_sha256: historyCredential?.certificate_thumbprint_sha256 ?? null,
        public_key_spki_sha256: historyCredential?.public_key_spki_sha256 ?? null,
        status: 'revoked',
        not_before: historyCredential?.not_before ?? current.certificate_not_before,
        not_after: historyCredential?.not_after ?? current.certificate_not_after,
        revoked_at: revokedAt,
      });
      if (!generation) {
        throw new DomainError(
          'DEVICE_CERTIFICATE_GENERATION_CONFLICT',
          'The certificate generation history conflicts with another serial or credential.',
          409,
        );
      }

      const updated = await transaction.replaceDevice(current.id, {
        external_id: current.external_id,
        hostname: current.hostname,
        serial_number: current.serial_number,
        owner_identity_id: current.owner_identity_id,
        device_group: current.device_group,
        certificate_serial: current.certificate_serial,
        certificate_status: 'revoked',
        certificate_not_before: current.certificate_not_before,
        certificate_not_after: current.certificate_not_after,
        certificate_revoked_at: revokedAt,
        posture_state: 'noncompliant',
        status: 'revoked',
        attributes: current.attributes,
        last_seen_at: current.last_seen_at,
        expected_version: request.body.expected_version,
      });
      if (!updated) conflict();
      return {
        device: updated,
        tunnel_credential_revoked: credential?.status === 'active',
        crl_entry_created: true,
        re_enrollment_required: true,
      };
    });
  });

  app.get<{ Querystring: PageQuery }>('/applications', { preHandler: deps.guard.require('registry:read'), schema: { querystring: PageQuerySchema } },
    (request) => deps.store.listApplications(pageRequest(request.query)));
  app.get<{ Params: IdParams }>('/applications/:id', { preHandler: deps.guard.require('registry:read'), schema: { params: IdParamsSchema } }, async (request) => {
    const value = await deps.store.getApplication(request.params.id); return value ?? notFound('Application');
  });
  app.post<{ Body: CreateApplicationBody }>('/applications', {
    preHandler: deps.guard.require('applications:write'), schema: { body: CreateApplicationBodySchema },
  }, async (request, reply) => {
    if (request.body.status !== 'draft') throw new DomainError('INVALID_INITIAL_STATE', 'Applications must be created in draft state', 422);
    const actor = requireFreshPrivilegedSession(request);
    const created = await deps.audit.mutateForPrincipal(actor, {
      action: 'application.create', resource_type: 'application', result: 'success', source_ip: request.ip, request_id: request.id,
      details: { fqdn: request.body.fqdn, requested_application_id: request.body.id ?? null },
    }, (transaction) => transaction.createApplication({
      ...request.body,
      listener_protocol: request.body.listener_protocol ?? 'tcp',
      listener_port: request.body.listener_port ?? 443,
      metadata: request.body.metadata as JsonObject,
    }));
    return reply.code(201).send(created);
  });
  app.patch<{ Params: IdParams; Body: UpdateApplicationBody }>('/applications/:id', {
    preHandler: deps.guard.require('applications:write'), schema: { params: IdParamsSchema, body: UpdateApplicationBodySchema },
  }, async (request) => {
    const actor = requireFreshPrivilegedSession(request); const current = await deps.store.getApplication(request.params.id); if (!current) notFound('Application');
    if (current.version !== request.body.expected_version) conflict();
    const binding = request.body.approved_deployment_generation;
    const { expected_version: _expectedVersion, change_request_id: _changeRequestId, ...patchFields } = request.body;
    const merged: Application = { ...current, ...patchFields, metadata: (request.body.metadata ?? current.metadata) as JsonObject };
    if (merged.status !== current.status && !applicationTransitions[current.status].includes(merged.status)) {
      throw new DomainError('INVALID_STATE_TRANSITION', `Cannot move application from ${current.status} to ${merged.status}`, 409);
    }
    validatePublishedApplicationManifest(merged);
    if (!canEditApplication(actor, current, merged)) throw new DomainError('FORBIDDEN_TRANSITION', 'Role is not permitted to make this application change', 403);
    const protectedChange = ['published', 'suspended'].includes(current.status) || merged.status === 'published';
    if (binding !== undefined) {
      requireFreshAdminSession(request);
      if (!protectedChange || !['published', 'suspended'].includes(merged.status)) {
        throw new DomainError('DEPLOYMENT_BINDING_STATE_INVALID', 'Only published or suspended applications can be bound', 409);
      }
      if (binding === null && current.approved_deployment_generation == null) {
        throw new DomainError('DEPLOYMENT_ALREADY_UNBOUND', 'The deployment is not bound', 409);
      }
      if (binding !== null && binding <= (current.deployment_high_water ?? 0)) {
        throw new DomainError('DEPLOYMENT_GENERATION_ROLLBACK', 'A deployment must advance the approved high-water mark', 409);
      }
    }
    const changeRequestId = request.body.change_request_id;
    const { change_request_id: _approvalId, ...approvalFields } = request.body;
    const requestedPatch = approvalFields as JsonObject;
    if (protectedChange && actor.auth_type !== 'session') {
      throw new DomainError('HUMAN_APPROVAL_REQUIRED', 'Protected application changes require a named user session', 403);
    }
    if (protectedChange && !changeRequestId) throw new DomainError('APPROVED_CHANGE_REQUIRED', 'A specific approved change request is required', 409);
    if (changeRequestId) {
      const change = await deps.store.getChangeRequest(changeRequestId);
      if (!change) throw new DomainError('APPROVED_CHANGE_REQUIRED', 'Change request does not exist', 409);
      validateApplicationChangeApproval(change, current.id, requestedPatch);
    }
    const updated = await deps.audit.mutateForPrincipal(actor, {
      action: merged.status === 'published' && current.status !== 'published' ? 'application.publish' : 'application.update',
      resource_type: 'application', resource_id: current.id, result: 'success', source_ip: request.ip, request_id: request.id,
      details: {
        fqdn: merged.fqdn, previous_status: current.status, status: merged.status,
        ...(binding !== undefined ? {
          previous_deployment_generation: current.approved_deployment_generation ?? null,
          approved_deployment_generation: binding, deployment_change_id: changeRequestId!,
          expected_version: current.version,
        } : {}),
      },
    }, async (transaction) => {
      if (protectedChange && changeRequestId) {
        const change = await transaction.getChangeRequest(changeRequestId);
        if (!change) throw new DomainError('APPROVED_CHANGE_REQUIRED', 'Change request has already been consumed or is invalid', 409);
        validateApplicationChangeApproval(change, current.id, requestedPatch);
        const applied = await transaction.transitionChangeRequest(change.id, {
          status: 'applied', expected_version: change.version, approved_by: null, approval_comment: null,
        });
        if (!applied) conflict();
      }
      const result = await transaction.replaceApplication(current.id, {
        ...(binding !== undefined ? { deployment_binding: { generation: binding, change_id: changeRequestId! } } : {}),
        name: merged.name, fqdn: merged.fqdn, business_owner: merged.business_owner, technical_owner: merged.technical_owner,
        criticality: merged.criticality, status: merged.status, vip_address: merged.vip_address, backends: merged.backends,
        listener_protocol: merged.listener_protocol, listener_port: merged.listener_port,
        tls_mode: merged.tls_mode, certificate_profile: merged.certificate_profile, logging_profile: merged.logging_profile,
        metadata: merged.metadata, expected_version: request.body.expected_version,
      });
      return result ?? conflict();
    });
    return updated;
  });

  app.get<{ Querystring: PolicyListQuery }>('/policies', { preHandler: deps.guard.require('registry:read'), schema: { querystring: PolicyListQuerySchema } }, (request) => {
    const query = pageRequest(request.query);
    return deps.store.listPolicies({ ...query, ...(request.query.application_id ? { application_id: request.query.application_id } : {}) });
  });
  app.get<{ Params: IdParams }>('/policies/:id', { preHandler: deps.guard.require('registry:read'), schema: { params: IdParamsSchema } }, async (request) => {
    const value = await deps.store.getPolicy(request.params.id); return value ?? notFound('Policy');
  });
  app.post<{ Body: CreatePolicyBody }>('/policies', { preHandler: deps.guard.require('policies:write'), schema: { body: CreatePolicyBodySchema } }, async (request, reply) => {
    const policyInput = normalizeCreatePolicyBody(request.body);
    validatePolicyForWrite(policyInput); const actor = requireFreshPrivilegedSession(request);
    const policyApplication = await deps.store.getApplication(policyInput.application_id);
    if (!policyApplication) notFound('Application');
    const protectedChange = ['published', 'suspended'].includes(policyApplication.status);
    const changeRequestId = request.body.change_request_id;
    const requestedCreation = (expectedVersion: number) => ({
      expected_version: expectedVersion,
      create_policy: policyInput,
    }) as unknown as JsonObject;
    if (protectedChange && !changeRequestId) {
      throw new DomainError('APPROVED_CHANGE_REQUIRED', 'A specific approved application change request is required to add a live policy', 409);
    }
    if (protectedChange && changeRequestId) {
      const change = await deps.store.getChangeRequest(changeRequestId);
      if (!change) throw new DomainError('APPROVED_CHANGE_REQUIRED', 'Change request does not exist', 409);
      validateApplicationChangeApproval(change, policyApplication.id, requestedCreation(policyApplication.version));
    }
    const created = await deps.audit.mutateForPrincipal(actor, {
      action: 'policy.create', resource_type: 'policy', result: 'success', source_ip: request.ip, request_id: request.id,
      details: {
        application_id: policyInput.application_id, name: policyInput.name, effect: policyInput.effect,
        principal_mode: policyInput.principal_mode, exact_device_count: policyInput.allowed_device_ids.length,
        device_group_count: policyInput.allowed_device_groups.length, change_request_id: changeRequestId ?? null,
      },
    }, async (transaction) => {
      const [lockedApplication] = await transaction.lockApplications([policyInput.application_id]);
      if (!lockedApplication) notFound('Application');
      const controlledChange = protectedChange || ['published', 'suspended'].includes(lockedApplication.status);
      if (controlledChange && !changeRequestId) {
        throw new DomainError('APPROVED_CHANGE_REQUIRED', 'A specific approved application change request is required to add a live policy', 409);
      }
      if (controlledChange && changeRequestId) {
        const change = await transaction.getChangeRequest(changeRequestId);
        if (!change) throw new DomainError('APPROVED_CHANGE_REQUIRED', 'Change request has already been consumed or is invalid', 409);
        validateApplicationChangeApproval(change, lockedApplication.id, requestedCreation(lockedApplication.version));
        const applied = await transaction.transitionChangeRequest(change.id, {
          status: 'applied', expected_version: change.version, approved_by: null, approval_comment: null,
        });
        if (!applied) conflict();
      }
      return transaction.createPolicy(policyInput);
    });
    return reply.code(201).send(created);
  });
  app.patch<{ Params: IdParams; Body: UpdatePolicyBody }>('/policies/:id', {
    preHandler: deps.guard.require('policies:write'), schema: { params: IdParamsSchema, body: UpdatePolicyBodySchema },
  }, async (request) => {
    const actor = requireFreshPrivilegedSession(request); const current = await deps.store.getPolicy(request.params.id); if (!current) notFound('Policy');
    const { expected_version: _expectedVersion, change_request_id: _changeRequestId, ...patchFields } = request.body;
    const { change_request_id: _approvalId, ...approvalFields } = request.body;
    const requestedPatch = approvalFields as JsonObject;
    const merged: Policy = { ...current, ...patchFields };
    validatePolicyForWrite(merged);
    const currentApplication = await deps.store.getApplication(current.application_id);
    if (!currentApplication) notFound('Application');
    const targetApplication = merged.application_id === current.application_id
      ? currentApplication
      : await deps.store.getApplication(merged.application_id);
    if (!targetApplication) notFound('Application');
    const protectedChange = [currentApplication, targetApplication].some((application) => ['published', 'suspended'].includes(application.status));
    const changeRequestId = request.body.change_request_id;
    if (protectedChange && actor.auth_type !== 'session') {
      throw new DomainError('HUMAN_APPROVAL_REQUIRED', 'Live policy changes require a named user session', 403);
    }
    if (protectedChange && !changeRequestId) {
      throw new DomainError('APPROVED_CHANGE_REQUIRED', 'A specific approved policy change request is required', 409);
    }
    if (protectedChange && changeRequestId) {
      const change = await deps.store.getChangeRequest(changeRequestId);
      if (!change) throw new DomainError('APPROVED_CHANGE_REQUIRED', 'Change request does not exist', 409);
      validatePolicyChangeApproval(change, current.id, requestedPatch);
    }
    const updated = await deps.audit.mutateForPrincipal(actor, {
      action: 'policy.update', resource_type: 'policy', resource_id: current.id, result: 'success', source_ip: request.ip, request_id: request.id,
      details: {
        application_id: merged.application_id, effect: merged.effect, enabled: merged.enabled, principal_mode: merged.principal_mode,
        exact_device_count: merged.allowed_device_ids.length, device_group_count: merged.allowed_device_groups.length,
        change_request_id: changeRequestId ?? null,
      },
    }, async (transaction) => {
      const lockedApplications = await transaction.lockApplications([current.application_id, merged.application_id]);
      const lockedCurrentApplication = lockedApplications.find((application) => application.id === current.application_id);
      const lockedTargetApplication = lockedApplications.find((application) => application.id === merged.application_id);
      if (!lockedCurrentApplication || !lockedTargetApplication) notFound('Application');
      const controlledChange = protectedChange
        || [lockedCurrentApplication, lockedTargetApplication].some((application) => ['published', 'suspended'].includes(application.status));
      if (controlledChange && actor.auth_type !== 'session') {
        throw new DomainError('HUMAN_APPROVAL_REQUIRED', 'Live policy changes require a named user session', 403);
      }
      if (controlledChange && !changeRequestId) {
        throw new DomainError('APPROVED_CHANGE_REQUIRED', 'A specific approved policy change request is required', 409);
      }
      if (controlledChange && changeRequestId) {
        const change = await transaction.getChangeRequest(changeRequestId);
        if (!change) throw new DomainError('APPROVED_CHANGE_REQUIRED', 'Change request has already been consumed or is invalid', 409);
        validatePolicyChangeApproval(change, current.id, requestedPatch);
        const applied = await transaction.transitionChangeRequest(change.id, {
          status: 'applied', expected_version: change.version, approved_by: null, approval_comment: null,
        });
        if (!applied) conflict();
      }
      const result = await transaction.replacePolicy(current.id, {
        application_id: merged.application_id, name: merged.name, description: merged.description, effect: merged.effect, priority: merged.priority,
        enabled: merged.enabled, principal_mode: merged.principal_mode, allowed_identity_ids: merged.allowed_identity_ids,
        allowed_user_groups: merged.allowed_user_groups, allowed_device_ids: merged.allowed_device_ids,
        allowed_device_groups: merged.allowed_device_groups, allowed_source_zones: merged.allowed_source_zones, required_posture: merged.required_posture,
        require_mfa: merged.require_mfa, session_ttl_seconds: merged.session_ttl_seconds, conditions: merged.conditions,
        expected_version: request.body.expected_version,
      });
      return result ?? conflict();
    });
    return updated;
  });

  app.get<{ Querystring: PageQuery }>('/change-requests', { preHandler: deps.guard.require('registry:read'), schema: { querystring: PageQuerySchema } },
    (request) => deps.store.listChangeRequests(pageRequest(request.query)));
  app.get<{ Params: IdParams }>('/change-requests/:id', { preHandler: deps.guard.require('registry:read'), schema: { params: IdParamsSchema } }, async (request) => {
    const value = await deps.store.getChangeRequest(request.params.id); return value ?? notFound('Change request');
  });
  app.post<{ Body: CreateChangeRequestBody }>('/change-requests', {
    preHandler: deps.guard.require('changes:write'), schema: { body: CreateChangeRequestBodySchema },
  }, async (request, reply) => {
    const actor = requireFreshPrivilegedSession(request);
    const start = new Date(request.body.implementation_start);
    const end = new Date(request.body.implementation_end);
    if (end <= start || end.getTime() - start.getTime() > 86_400_000) {
      throw new DomainError('INVALID_IMPLEMENTATION_WINDOW', 'Implementation window must be positive and no longer than 24 hours', 422);
    }
    if (['application', 'policy'].includes(request.body.resource_type)) {
      if (!request.body.resource_id) throw new DomainError('RESOURCE_BINDING_REQUIRED', 'Application and policy changes require a resource ID', 422);
      const expectedVersion = request.body.proposed_change.expected_version;
      if (!Number.isInteger(expectedVersion) || Number(expectedVersion) < 1) {
        throw new DomainError('RESOURCE_BINDING_REQUIRED', 'Proposed application and policy changes require expected_version', 422);
      }
      const resource = request.body.resource_type === 'application'
        ? await deps.store.getApplication(request.body.resource_id)
        : await deps.store.getPolicy(request.body.resource_id);
      if (!resource) notFound(request.body.resource_type === 'application' ? 'Application' : 'Policy');
      if (resource.version !== expectedVersion) {
        throw new DomainError('VERSION_CONFLICT', 'Proposed change is not based on the current resource version', 409);
      }
    }
    const created = await deps.audit.mutateForPrincipal(actor, {
      action: 'change_request.create', resource_type: 'change_request', result: 'success', source_ip: request.ip, request_id: request.id,
      details: {
        title: request.body.title, resource_type: request.body.resource_type, resource_id: request.body.resource_id,
        external_change_id: request.body.external_change_id, evidence_sha256: request.body.evidence_sha256.toLowerCase(),
      },
    }, (transaction) => transaction.createChangeRequest({
      ...request.body, evidence_sha256: request.body.evidence_sha256.toLowerCase(),
      proposed_change: request.body.proposed_change as JsonObject, rollback_plan: request.body.rollback_plan as JsonValue,
      requested_by: actor.subject,
    }));
    return reply.code(201).send(created);
  });
  app.post<{ Params: IdParams; Body: TransitionChangeRequestBody }>('/change-requests/:id/transition', {
    preHandler: deps.guard.require('changes:write'), schema: { params: IdParamsSchema, body: TransitionChangeRequestBodySchema },
  }, async (request) => {
    const actor = requireFreshPrivilegedSession(request); const current = await deps.store.getChangeRequest(request.params.id); if (!current) notFound('Change request');
    if (!changeTransitions[current.status].includes(request.body.status)) throw new DomainError('INVALID_STATE_TRANSITION', `Cannot move change request from ${current.status} to ${request.body.status}`, 409);
    if (request.body.status === 'submitted' && actor.subject !== current.requested_by) {
      throw new DomainError('REQUESTER_REQUIRED', 'Only the requester can submit this change', 403);
    }
    const approvalAction = ['approved', 'rejected'].includes(request.body.status);
    if (approvalAction && (!hasPermission(actor, 'changes:approve') || actor.auth_type !== 'session')) {
      throw new DomainError('HUMAN_APPROVAL_REQUIRED', 'This transition requires a named approver', 403);
    }
    if (request.body.status === 'approved' && actor.subject === current.requested_by) {
      throw new DomainError('SEPARATION_OF_DUTIES', 'Requester cannot approve their own change', 409);
    }
    const updated = await deps.audit.mutateForPrincipal(actor, {
      action: `change_request.${request.body.status}`, resource_type: 'change_request', resource_id: current.id,
      result: 'success', source_ip: request.ip, request_id: request.id,
      details: { previous_status: current.status, status: request.body.status },
    }, (transaction) => transaction.transitionChangeRequest(current.id, {
      status: request.body.status, expected_version: request.body.expected_version,
      approved_by: request.body.status === 'approved' ? actor.subject : null,
      approval_comment: request.body.approval_comment ?? null,
    }));
    return updated ?? conflict();
  });
}
