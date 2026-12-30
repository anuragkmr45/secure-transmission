import { createHash, randomUUID } from 'node:crypto';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { AuditService } from '../audit/service.js';
import { canonicalJson } from '../audit/canonical.js';
import { Value } from '@sinclair/typebox/value';
import type { AppConfig } from '../config.js';
import {
  assessDevicePosture,
  type AnyDevicePostureMeasurements,
} from '../domain/device-posture.js';
import { DomainError } from '../errors.js';
import type { AuthGuard } from '../http/auth-guard.js';
import { peerThumbprint, type MtlsProxyHeaderConfig } from '../http/mtls-peer.js';
import {
  AcknowledgeDevicePostureFindingBodySchema,
  DevicePostureCheckInBodySchema,
  DevicePostureMeasurementsSchema,
  DevicePostureFindingParamsSchema,
  IdParamsSchema,
  PageQuerySchema,
  pageRequest,
  type AcknowledgeDevicePostureFindingBody,
  type DevicePostureCheckInBody,
  type DevicePostureFindingParams,
  type IdParams,
  type PageQuery,
} from '../schemas.js';
import type { ControlPlaneStore } from '../store/types.js';
import type { Device, JsonObject, JsonValue, Principal } from '../types.js';

interface Dependencies {
  store: ControlPlaneStore;
  audit: AuditService;
  guard: AuthGuard;
  mtlsProxy: NonNullable<AppConfig['tunnelBroker']> | null;
}

const DIRECT_MTLS_ONLY: MtlsProxyHeaderConfig = {
  trustMtlsProxyHeaders: false,
  mtlsProxyCidrs: [],
};
const MAX_REPORT_AGE_MS = 10 * 60 * 1000;
const MAX_FUTURE_SKEW_MS = 2 * 60 * 1000;
const MAX_PRIVILEGED_MFA_AGE_MS = 8 * 60 * 60 * 1000;
const MFA_METHODS = new Set(['otp', 'totp', 'webauthn', 'smartcard']);

export async function registerDevicePostureRoutes(app: FastifyInstance, deps: Dependencies): Promise<void> {
  app.get<{ Params: IdParams }>('/devices/:id/posture/check-ins', {
    schema: { params: IdParamsSchema },
    config: { rateLimit: { max: 12, timeWindow: '1 minute' } },
  }, async (request) => {
    try {
      const certificateThumbprint = peerThumbprint(request, deps.mtlsProxy ?? DIRECT_MTLS_ONLY);
      const { device } = await requireActivePostureCredential(
        deps.store,
        request.params.id,
        certificateThumbprint,
      );
      const latest = await deps.store.getLatestDevicePostureReport(device.id);
      const lastGeneration = latest?.generation ?? 0;
      if (lastGeneration >= Number.MAX_SAFE_INTEGER) {
        throw new DomainError(
          'POSTURE_GENERATION_EXHAUSTED',
          'The posture generation is exhausted; governed device re-enrollment is required',
          409,
        );
      }
      return {
        device_id: device.id,
        last_generation: lastGeneration,
        next_generation: lastGeneration + 1,
        last_nonce_sha256: latest?.nonce_sha256 ?? null,
        last_received_at: latest?.received_at ?? null,
        device: {
          status: device.status,
          posture_state: device.posture_state,
          version: device.version,
        },
        limitations: {
          universal_hardware_identity: false,
          remote_attestation_of_live_report: false,
          raw_hardware_or_network_identifiers_stored: false,
        },
      };
    } catch (error) {
      if (error instanceof DomainError) {
        await deps.audit.record({
          actor_type: 'system',
          actor_id: 'device-posture-ingress',
          action: 'device_posture.status_read',
          resource_type: 'device',
          resource_id: request.params.id,
          result: error.statusCode === 401 || error.statusCode === 403 ? 'denied' : 'failure',
          source_ip: request.ip,
          request_id: request.id,
          details: { error_code: error.code, correlation_id: request.id },
        }).catch(() => undefined);
      }
      throw error;
    }
  });

  app.post<{ Params: IdParams; Body: DevicePostureCheckInBody }>('/devices/:id/posture/check-ins', {
    schema: { params: IdParamsSchema, body: DevicePostureCheckInBodySchema },
    config: { rateLimit: { max: 12, timeWindow: '1 minute' } },
  }, async (request, reply) => {
    try {
      const certificateThumbprint = peerThumbprint(request, deps.mtlsProxy ?? DIRECT_MTLS_ONLY);
      const result = await recordCheckIn(request, deps, certificateThumbprint);
      return reply.code(201).send(result);
    } catch (error) {
      if (error instanceof DomainError) {
        await recordDeniedCheckIn(request, deps, error).catch(() => undefined);
      }
      throw error;
    }
  });

  app.get<{ Params: IdParams; Querystring: PageQuery }>('/devices/:id/posture/reports', {
    preHandler: deps.guard.require('registry:read'),
    schema: { params: IdParamsSchema, querystring: PageQuerySchema },
  }, async (request) => {
    await requireRegisteredDevice(deps.store, request.params.id);
    return deps.store.listDevicePostureReports(request.params.id, pageRequest(request.query));
  });

  app.get<{ Params: IdParams; Querystring: PageQuery }>('/devices/:id/posture/findings', {
    preHandler: deps.guard.require('registry:read'),
    schema: { params: IdParamsSchema, querystring: PageQuerySchema },
  }, async (request) => {
    await requireRegisteredDevice(deps.store, request.params.id);
    return deps.store.listDevicePostureFindings(request.params.id, pageRequest(request.query));
  });

  app.post<{ Params: DevicePostureFindingParams; Body: AcknowledgeDevicePostureFindingBody }>(
    '/devices/:id/posture/findings/:finding_id/acknowledge',
    {
      preHandler: deps.guard.require('devices:write'),
      schema: {
        params: DevicePostureFindingParamsSchema,
        body: AcknowledgeDevicePostureFindingBodySchema,
      },
    },
    async (request) => {
      const actor = requireFreshPrivilegedSession(request);
      const acknowledgementNote = request.body.note.trim();
      if (acknowledgementNote.length < 3) {
        throw new DomainError('POSTURE_ACKNOWLEDGEMENT_NOTE_REQUIRED', 'Enter a meaningful review note or ticket reference', 422);
      }
      const current = await deps.store.getDevicePostureFinding(request.params.id, request.params.finding_id);
      if (!current) throw new DomainError('POSTURE_FINDING_NOT_FOUND', 'Device posture finding not found', 404);
      if (current.status !== 'open') {
        throw new DomainError('POSTURE_FINDING_ALREADY_ACKNOWLEDGED', 'This finding is already acknowledged', 409);
      }
      const updated = await deps.audit.mutateForPrincipal(actor, {
        action: 'device_posture.finding_acknowledge',
        resource_type: 'device_posture_finding',
        resource_id: current.id,
        result: 'success',
        source_ip: request.ip,
        request_id: request.id,
        details: {
          device_id: current.device_id,
          report_id: current.report_id,
          finding_code: current.code,
          severity: current.severity,
          re_enrollment_required: current.re_enrollment_required,
          note_length: acknowledgementNote.length,
          state_unchanged: true,
        },
      }, async (transaction) => {
        const result = await transaction.acknowledgeDevicePostureFinding(
          request.params.id,
          request.params.finding_id,
          {
            expected_version: request.body.expected_version,
            acknowledged_by: actor.id,
            acknowledgement_note: acknowledgementNote,
          },
        );
        if (!result) {
          throw new DomainError('VERSION_CONFLICT', 'The finding changed; refresh and try again', 409);
        }
        return result;
      });
      return {
        finding: updated,
        device_state_changed: false,
        guidance: updated.re_enrollment_required
          ? 'Acknowledgement records review only. Verify custody and complete governed device re-enrollment before restoring access.'
          : 'Acknowledgement records review only. It does not override device posture or restore access.',
      };
    },
  );
}

async function recordCheckIn(
  request: FastifyRequest<{ Params: IdParams; Body: DevicePostureCheckInBody }>,
  deps: Dependencies,
  certificateThumbprint: string,
) {
  if (request.params.id !== request.body.device_id) {
    throw new DomainError('POSTURE_DEVICE_BINDING_MISMATCH', 'The report device does not match its URL binding', 403);
  }
  if (certificateThumbprint !== request.body.certificate_thumbprint_sha256) {
    throw new DomainError('POSTURE_CERTIFICATE_BINDING_MISMATCH', 'The report certificate does not match the verified mTLS peer', 403);
  }
  validateObservationTime(request.body.observed_at);
  const initialCredential = await requireActivePostureCredential(
    deps.store,
    request.params.id,
    certificateThumbprint,
  );
  const initialLatest = await deps.store.getLatestDevicePostureReport(request.params.id);
  requireNextGeneration(initialLatest?.generation ?? 0, request.body.generation);
  const initialRelease = await deps.store.getLatestDemoDeviceInstallationRelease(request.params.id);
  const nonceSha256 = digest(request.body.nonce);
  const reportSha256 = digest(canonicalJson(request.body as unknown as JsonValue));
  const auditDetails: JsonObject = {
    generation: request.body.generation,
    report_sha256: reportSha256,
    certificate_thumbprint_suffix: certificateThumbprint.slice(-12),
    correlation_id: request.id,
  };

  const recorded = await deps.audit.mutate({
    actor_type: 'system',
    actor_id: `device:${request.params.id}`,
    action: 'device_posture.check_in',
    resource_type: 'device',
    resource_id: request.params.id,
    result: 'success',
    source_ip: request.ip,
    request_id: request.id,
    details: auditDetails,
  }, async (transaction) => {
    validateObservationTime(request.body.observed_at);
    const { device, credential } = await requireActivePostureCredential(
      transaction,
      request.params.id,
      certificateThumbprint,
    );
    if (
      credential.version !== initialCredential.credential.version
      || device.version !== initialCredential.device.version
    ) {
      throw new DomainError('POSTURE_SECURITY_STATE_CHANGED', 'Device security state changed during the check-in', 409);
    }
    const latest = await transaction.getLatestDevicePostureReport(device.id);
    requireNextGeneration(latest?.generation ?? 0, request.body.generation);
    const latestRelease = await transaction.getLatestDemoDeviceInstallationRelease(device.id);
    if (latestRelease?.id !== initialRelease?.id) {
      throw new DomainError('POSTURE_INSTALLATION_RELEASE_CHANGED', 'The issued client setup changed during the check-in', 409);
    }
    const currentMeasurements = request.body.measurements as AnyDevicePostureMeasurements;
    const previousMeasurements = latest ? parseStoredMeasurements(latest.measurements) : null;
    const assessment = assessDevicePosture({
      current: currentMeasurements,
      previous: previousMeasurements,
      expectedInstallationBindingSha256: latestRelease?.binding_sha256 ?? null,
    });
    auditDetails.assessment = assessment.assessment;
    auditDetails.auto_quarantined = assessment.auto_quarantine;
    auditDetails.finding_codes = assessment.findings.map((finding) => finding.code);
    const reportId = randomUUID();
    const postureRecord = await transaction.recordDevicePostureAssessment({
      report: {
        id: reportId,
        device_id: device.id,
        generation: request.body.generation,
        nonce_sha256: nonceSha256,
        certificate_thumbprint_sha256: certificateThumbprint,
        observed_at: request.body.observed_at,
        compared_to_report_id: latest?.id ?? null,
        report_sha256: reportSha256,
        measurements: currentMeasurements as unknown as JsonObject,
        assessment: assessment.assessment,
        auto_quarantined: assessment.auto_quarantine,
        correlation_id: request.id,
      },
      findings: assessment.findings.map((finding) => ({
        id: randomUUID(),
        ...finding,
        previous_value: finding.previous_value,
        current_value: finding.current_value,
      })),
    });
    if (!postureRecord) {
      throw new DomainError('POSTURE_REPORT_REPLAYED', 'This posture generation or nonce was already used', 409);
    }
    const observedAt = new Date().toISOString();
    const nextPostureState = assessment.auto_quarantine ? 'noncompliant' : device.posture_state;
    const nextStatus = assessment.auto_quarantine && device.status === 'active' ? 'quarantined' : device.status;
    const securityStateChanged = nextPostureState !== device.posture_state || nextStatus !== device.status;
    const updated = await transaction.replaceDevice(device.id, {
      external_id: device.external_id,
      hostname: device.hostname,
      serial_number: device.serial_number,
      owner_identity_id: device.owner_identity_id,
      device_group: device.device_group,
      certificate_serial: device.certificate_serial,
      certificate_status: device.certificate_status,
      certificate_not_before: device.certificate_not_before,
      certificate_not_after: device.certificate_not_after,
      certificate_revoked_at: device.certificate_revoked_at,
      posture_state: nextPostureState,
      status: nextStatus,
      // Posture summaries stay in the append-only posture tables. Device
      // attributes are administrator-editable metadata and therefore must
      // never be used as an authoritative security signal.
      attributes: device.attributes,
      last_seen_at: observedAt,
      expected_version: device.version,
    });
    if (!updated) {
      throw new DomainError('VERSION_CONFLICT', 'The device changed; retry with a fresh posture generation', 409);
    }
    return { postureRecord, device: updated, securityStateChanged };
  });

  return {
    report: recorded.postureRecord.report,
    findings: recorded.postureRecord.findings,
    action: recorded.postureRecord.report.auto_quarantined
      ? recorded.securityStateChanged
        ? 'quarantined_and_active_tunnels_terminated'
        : 'quarantine_retained'
      : recorded.postureRecord.report.assessment === 'review'
        ? 'recorded_for_review'
        : 'recorded_no_automatic_action',
    device: {
      id: recorded.device.id,
      status: recorded.device.status,
      posture_state: recorded.device.posture_state,
      last_seen_at: recorded.device.last_seen_at,
      version: recorded.device.version,
    },
    limitations: {
      universal_hardware_identity: false,
      remote_attestation_of_live_report: false,
      raw_hardware_or_network_identifiers_stored: false,
    },
  };
}

async function requireActivePostureCredential(
  store: ControlPlaneStore,
  deviceId: string,
  thumbprint: string,
) {
  const credential = await store.findDeviceTunnelCredentialByThumbprint(thumbprint);
  const device = await store.getDevice(deviceId);
  const now = Date.now();
  if (!device || !credential || credential.device_id !== device.id) {
    throw new DomainError('POSTURE_DEVICE_CERTIFICATE_NOT_BOUND', 'The verified certificate is not bound to this registered device', 403);
  }
  if (
    !['active', 'quarantined'].includes(device.status)
    || device.certificate_status !== 'valid'
    || device.certificate_revoked_at !== null
    || !activeWindow(device.certificate_not_before, device.certificate_not_after, now)
    || credential.status !== 'active'
    || credential.revoked_at !== null
    || !activeWindow(credential.not_before, credential.not_after, now)
  ) {
    throw new DomainError('POSTURE_DEVICE_CERTIFICATE_NOT_ACTIVE', 'The device or its certificate is not active for posture reporting', 403);
  }
  return { device, credential };
}

async function requireRegisteredDevice(store: ControlPlaneStore, deviceId: string): Promise<Device> {
  const device = await store.getDevice(deviceId);
  if (!device) throw new DomainError('DEVICE_NOT_FOUND', 'Device not found', 404);
  return device;
}

function requireNextGeneration(previousGeneration: number, currentGeneration: number): void {
  if (currentGeneration !== previousGeneration + 1) {
    throw new DomainError(
      currentGeneration <= previousGeneration ? 'POSTURE_REPORT_REPLAYED' : 'POSTURE_GENERATION_GAP',
      currentGeneration <= previousGeneration
        ? 'This posture generation was already used'
        : `The next posture generation must be ${previousGeneration + 1}`,
      409,
    );
  }
}

function validateObservationTime(value: string): void {
  const timestamp = Date.parse(value);
  const now = Date.now();
  if (!Number.isFinite(timestamp) || timestamp < now - MAX_REPORT_AGE_MS || timestamp > now + MAX_FUTURE_SKEW_MS) {
    throw new DomainError('POSTURE_REPORT_NOT_FRESH', 'Posture observations must be recent and within the allowed clock skew', 422);
  }
}

function parseStoredMeasurements(value: JsonObject): AnyDevicePostureMeasurements {
  if (!Value.Check(DevicePostureMeasurementsSchema, value)) {
    throw new DomainError('POSTURE_BASELINE_INVALID', 'The stored posture baseline is invalid; keep the device state unchanged and investigate', 503);
  }
  return value as unknown as AnyDevicePostureMeasurements;
}

function activeWindow(notBefore: string, notAfter: string, now: number): boolean {
  const start = Date.parse(notBefore);
  const end = Date.parse(notAfter);
  return Number.isFinite(start) && Number.isFinite(end) && start <= now && end > now;
}

function digest(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function requireFreshPrivilegedSession(request: FastifyRequest): Principal & { auth_type: 'session' } {
  const principal = request.principal;
  if (
    !principal
    || principal.auth_type !== 'session'
    || !principal.session_id
    || !principal.authentication_methods?.some((method) => MFA_METHODS.has(method))
    || !principal.mfa_authenticated_at
  ) {
    throw new DomainError('FRESH_MFA_REQUIRED', 'A named administrator session with MFA is required', 403);
  }
  const mfaAt = Date.parse(principal.mfa_authenticated_at);
  if (!Number.isFinite(mfaAt) || mfaAt > Date.now() || Date.now() - mfaAt > MAX_PRIVILEGED_MFA_AGE_MS) {
    throw new DomainError('MFA_FRESHNESS_REQUIRED', 'MFA is too old; authenticate again', 403);
  }
  return principal as Principal & { auth_type: 'session' };
}

async function recordDeniedCheckIn(
  request: FastifyRequest<{ Params: IdParams; Body: DevicePostureCheckInBody }>,
  deps: Dependencies,
  error: DomainError,
): Promise<void> {
  await deps.audit.record({
    actor_type: 'system',
    actor_id: 'device-posture-ingress',
    action: 'device_posture.check_in',
    resource_type: 'device',
    resource_id: request.params.id,
    result: error.statusCode === 401 || error.statusCode === 403 ? 'denied' : 'failure',
    source_ip: request.ip,
    request_id: request.id,
    details: {
      error_code: error.code,
      generation: request.body.generation,
      correlation_id: request.id,
    },
  });
}
