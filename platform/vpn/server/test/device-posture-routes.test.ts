import { randomUUID, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';
import { AuditService } from '../src/audit/service.js';
import type { AppConfig } from '../src/config.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerDevicePostureRoutes } from '../src/routes/device-posture.js';
import type {
  AcknowledgeDevicePostureFindingInput,
  ControlPlaneStore,
  RecordDevicePostureAssessmentInput,
  ReplaceDeviceInput,
} from '../src/store/types.js';
import type {
  AuditEvent,
  AuditInput,
  DemoDeviceInstallationRelease,
  Device,
  DevicePostureFinding,
  DevicePostureReport,
  DeviceTunnelCredential,
  Page,
  PageRequest,
  Principal,
} from '../src/types.js';

const deviceId = '22222222-2222-4222-8222-222222222222';
const adminId = '11111111-1111-4111-8111-111111111111';
const certificate = readFileSync(join(process.cwd(), 'test', 'fixtures', 'proxy-client-cert.crt'), 'utf8');
const thumbprint = new X509Certificate(certificate).fingerprint256.replaceAll(':', '').toLowerCase();
const certificateHeaders = {
  'x-st-client-cert-verified': 'SUCCESS',
  'x-st-client-cert': encodeURIComponent(certificate),
};
const hash = (value: string) => value.repeat(64).slice(0, 64);

function measurements(binding = hash('a'), network = hash('1')) {
  return {
    installation_binding_sha256: binding,
    hardware_identity_hmac_sha256: hash('b'),
    tpm_present: true,
    tpm_ek_public_sha256: hash('c'),
    secure_boot_enabled: true,
    os: { family: 'windows' as const, version: '11', build: '26100.1000', architecture: 'x64' as const },
    client: { version: '1.0.0', executable_sha256: hash('d') },
    wfp: { enforced: true, policy_sha256: hash('e') },
    protected_dns: { enforced: true, policy_sha256: hash('f') },
    network_identity_hmac_sha256: network,
  };
}

function checkIn(generation: number, binding = hash('a'), network = hash('1')) {
  return {
    device_id: deviceId,
    generation,
    nonce: Buffer.alloc(32, generation).toString('base64url'),
    observed_at: new Date().toISOString(),
    certificate_thumbprint_sha256: thumbprint,
    measurements: measurements(binding, network),
  };
}

class PostureStore implements Partial<ControlPlaneStore> {
  device: Device = {
    id: deviceId,
    external_id: 'computer-01',
    hostname: 'computer-01.test',
    serial_number: null,
    owner_identity_id: null,
    device_group: 'Managed',
    certificate_serial: 'AABBCCDD',
    certificate_status: 'valid',
    certificate_not_before: new Date(Date.now() - 60_000).toISOString(),
    certificate_not_after: new Date(Date.now() + 86_400_000).toISOString(),
    certificate_revoked_at: null,
    posture_state: 'compliant',
    status: 'active',
    attributes: {},
    last_seen_at: null,
    version: 1,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
  credential: DeviceTunnelCredential = {
    device_id: deviceId,
    certificate_thumbprint_sha256: thumbprint,
    public_key_spki_sha256: null,
    status: 'active',
    not_before: new Date(Date.now() - 60_000).toISOString(),
    not_after: new Date(Date.now() + 86_400_000).toISOString(),
    revoked_at: null,
    version: 1,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
  release: DemoDeviceInstallationRelease = {
    id: '33333333-3333-4333-8333-333333333333',
    device_id: deviceId,
    binding_sha256: hash('a'),
    uninstall_credential_version: 1,
    bootstrap_expires_at: new Date(Date.now() + 86_400_000).toISOString(),
    generated_by: adminId,
    created_at: new Date().toISOString(),
  };
  reports: DevicePostureReport[] = [];
  findings: DevicePostureFinding[] = [];
  audits: AuditInput[] = [];

  async auditedMutation<T>(input: AuditInput, _key: string, operation: (store: ControlPlaneStore) => Promise<T>): Promise<T> {
    const result = await operation(this as unknown as ControlPlaneStore);
    this.audits.push(structuredClone(input));
    return result;
  }

  async appendAudit(input: AuditInput): Promise<AuditEvent> {
    this.audits.push(structuredClone(input));
    return {
      sequence: this.audits.length,
      id: randomUUID(),
      occurred_at: new Date().toISOString(),
      request_id: input.request_id ?? null,
      actor_type: input.actor_type,
      actor_id: input.actor_id,
      action: input.action,
      resource_type: input.resource_type,
      resource_id: input.resource_id ?? null,
      result: input.result,
      source_ip: input.source_ip ?? null,
      details: input.details ?? {},
      previous_hash: hash('0'),
      event_hash: hash('1'),
    };
  }

  async getDevice(id: string) { return id === deviceId ? this.device : null; }
  async findDeviceTunnelCredentialByThumbprint(value: string) { return value === thumbprint ? this.credential : null; }
  async getLatestDemoDeviceInstallationRelease(id: string) { return id === deviceId ? this.release : null; }
  async getLatestDevicePostureReport(id: string) { return id === deviceId ? this.reports.at(-1) ?? null : null; }

  async replaceDevice(id: string, input: ReplaceDeviceInput) {
    if (id !== this.device.id || input.expected_version !== this.device.version) return null;
    this.device = {
      ...this.device,
      ...input,
      version: this.device.version + 1,
      updated_at: new Date().toISOString(),
    };
    return this.device;
  }

  async recordDevicePostureAssessment(input: RecordDevicePostureAssessmentInput) {
    if (
      this.reports.some((report) => report.generation === input.report.generation || report.nonce_sha256 === input.report.nonce_sha256)
    ) return null;
    const now = new Date().toISOString();
    const report: DevicePostureReport = { ...input.report, received_at: now, created_at: now };
    const findings = input.findings.map<DevicePostureFinding>((finding) => ({
      ...finding,
      report_id: report.id,
      device_id: report.device_id,
      status: 'open',
      acknowledged_at: null,
      acknowledged_by: null,
      acknowledgement_note: null,
      version: 1,
      created_at: now,
    }));
    this.reports.push(report);
    this.findings.push(...findings);
    return { report, findings };
  }

  async listDevicePostureReports(_id: string, query: PageRequest): Promise<Page<DevicePostureReport>> {
    return { items: this.reports, total: this.reports.length, page: query.page, page_size: query.page_size };
  }

  async listDevicePostureFindings(_id: string, query: PageRequest): Promise<Page<DevicePostureFinding>> {
    return { items: this.findings, total: this.findings.length, page: query.page, page_size: query.page_size };
  }

  async getDevicePostureFinding(id: string, findingId: string) {
    return this.findings.find((finding) => finding.device_id === id && finding.id === findingId) ?? null;
  }

  async acknowledgeDevicePostureFinding(id: string, findingId: string, input: AcknowledgeDevicePostureFindingInput) {
    const index = this.findings.findIndex((finding) => finding.device_id === id && finding.id === findingId);
    const finding = this.findings[index];
    if (!finding || finding.status !== 'open' || finding.version !== input.expected_version) return null;
    const updated: DevicePostureFinding = {
      ...finding,
      status: 'acknowledged',
      acknowledged_at: new Date().toISOString(),
      acknowledged_by: input.acknowledged_by,
      acknowledgement_note: input.acknowledgement_note,
      version: finding.version + 1,
    };
    this.findings[index] = updated;
    return updated;
  }
}

async function testApp(store: PostureStore) {
  const app = Fastify({ ajv: { customOptions: { removeAdditional: false } } });
  const administrator: Principal = {
    auth_type: 'session',
    id: adminId,
    subject: adminId,
    roles: ['security_admin'],
    permissions: [],
    session_id: '44444444-4444-4444-8444-444444444444',
    authentication_methods: ['password', 'totp'],
    authenticated_at: new Date().toISOString(),
    mfa_authenticated_at: new Date().toISOString(),
  };
  app.addHook('onRequest', async (request) => { request.principal = administrator; });
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DomainError) {
      return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
    }
    if (error && typeof error === 'object' && 'validation' in error && error.validation) {
      return reply.code(400).send({ error: { code: 'VALIDATION_ERROR', message: 'Request validation failed' } });
    }
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR', message: error instanceof Error ? error.message : 'Unknown error' } });
  });
  const guard = { require: () => async () => undefined } as unknown as AuthGuard;
  const mtlsProxy = {
    trustMtlsProxyHeaders: true,
    mtlsProxyCidrs: ['127.0.0.1/32'],
  } as NonNullable<AppConfig['tunnelBroker']>;
  await registerDevicePostureRoutes(app, {
    store: store as unknown as ControlPlaneStore,
    audit: new AuditService(store as unknown as ControlPlaneStore, 'field-encryption-key-with-at-least-32-bytes'),
    guard,
    mtlsProxy,
  });
  return app;
}

describe('device posture routes', () => {
  for (const family of ['linux', 'macos'] as const) {
    it(`accepts repeated ${family} certificate-bound native reports and rejects mismatched engines`, async () => {
      const store = new PostureStore(); const app = await testApp(store);
      const makePayload = (generation: number) => {
        const initial = checkIn(generation); const { wfp, os: _os, ...common } = initial.measurements;
        return { ...initial, measurements: { ...common, os: { family, version: '24.04', build: '1.0', architecture: 'arm64' },
          traffic_protection: { engine: family === 'linux' ? 'nftables' : 'pf', ...wfp } } };
      };
      for (const generation of [1, 2]) {
        const result = await app.inject({ method: 'POST', url: `/devices/${deviceId}/posture/check-ins`, headers: certificateHeaders, payload: makePayload(generation) });
        expect(result.statusCode).toBe(201); expect(result.json().report.measurements.os.family).toBe(family);
      }
      const invalid = makePayload(3); invalid.measurements.traffic_protection.engine = family === 'linux' ? 'pf' : 'nftables';
      const result = await app.inject({ method: 'POST', url: `/devices/${deviceId}/posture/check-ins`, headers: certificateHeaders, payload: invalid });
      expect(result.statusCode).toBe(400); expect(store.reports).toHaveLength(2);
      await app.close();
    });
  }
  it('records a certificate-bound baseline, rejects replay, and quarantines issued-binding drift', async () => {
    const store = new PostureStore();
    const app = await testApp(store);

    const initialCursor = await app.inject({
      method: 'GET',
      url: `/devices/${deviceId}/posture/check-ins`,
      headers: certificateHeaders,
    });
    expect(initialCursor.statusCode).toBe(200);
    expect(initialCursor.json()).toMatchObject({
      device_id: deviceId,
      last_generation: 0,
      next_generation: 1,
      last_nonce_sha256: null,
      last_received_at: null,
      device: { status: 'active', posture_state: 'compliant', version: 1 },
      limitations: {
        universal_hardware_identity: false,
        remote_attestation_of_live_report: false,
        raw_hardware_or_network_identifiers_stored: false,
      },
    });

    const first = await app.inject({
      method: 'POST',
      url: `/devices/${deviceId}/posture/check-ins`,
      headers: certificateHeaders,
      payload: checkIn(1),
    });
    expect(first.statusCode).toBe(201);
    expect(first.json()).toMatchObject({
      report: { generation: 1, assessment: 'healthy', auto_quarantined: false },
      findings: [],
      action: 'recorded_no_automatic_action',
      limitations: {
        universal_hardware_identity: false,
        remote_attestation_of_live_report: false,
        raw_hardware_or_network_identifiers_stored: false,
      },
    });
    expect(store.reports[0]?.nonce_sha256).toMatch(/^[a-f0-9]{64}$/u);
    expect(JSON.stringify(store.reports[0])).not.toContain(checkIn(1).nonce);
    expect(store.device.attributes).toEqual({});

    const acceptedCursor = await app.inject({
      method: 'GET',
      url: `/devices/${deviceId}/posture/check-ins`,
      headers: certificateHeaders,
    });
    expect(acceptedCursor.statusCode).toBe(200);
    expect(acceptedCursor.json()).toMatchObject({
      device_id: deviceId,
      last_generation: 1,
      next_generation: 2,
      last_nonce_sha256: store.reports[0]?.nonce_sha256,
      last_received_at: store.reports[0]?.received_at,
    });

    const replay = await app.inject({
      method: 'POST',
      url: `/devices/${deviceId}/posture/check-ins`,
      headers: certificateHeaders,
      payload: checkIn(1),
    });
    expect(replay.statusCode).toBe(409);
    expect(replay.json().error.code).toBe('POSTURE_REPORT_REPLAYED');
    expect(store.audits.at(-1)).toMatchObject({ result: 'failure', details: { error_code: 'POSTURE_REPORT_REPLAYED' } });

    const reusedNonce = await app.inject({
      method: 'POST',
      url: `/devices/${deviceId}/posture/check-ins`,
      headers: certificateHeaders,
      payload: { ...checkIn(2), nonce: checkIn(1).nonce },
    });
    expect(reusedNonce.statusCode).toBe(409);
    expect(reusedNonce.json().error.code).toBe('POSTURE_REPORT_REPLAYED');
    expect(store.reports).toHaveLength(1);

    const drift = await app.inject({
      method: 'POST',
      url: `/devices/${deviceId}/posture/check-ins`,
      headers: certificateHeaders,
      payload: checkIn(2, hash('9')),
    });
    expect(drift.statusCode).toBe(201);
    expect(drift.json()).toMatchObject({
      report: { generation: 2, assessment: 'quarantine', auto_quarantined: true },
      action: 'quarantined_and_active_tunnels_terminated',
      device: { status: 'quarantined', posture_state: 'noncompliant' },
    });
    expect(store.audits.at(-1)?.details).toMatchObject({
      assessment: 'quarantine',
      auto_quarantined: true,
      finding_codes: expect.arrayContaining(['installation_binding_not_issued']),
    });
    await app.close();
  });

  it('denies a report whose claimed certificate differs from the verified mTLS certificate', async () => {
    const store = new PostureStore();
    const app = await testApp(store);
    const response = await app.inject({
      method: 'POST',
      url: `/devices/${deviceId}/posture/check-ins`,
      headers: certificateHeaders,
      payload: { ...checkIn(1), certificate_thumbprint_sha256: hash('9') },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('POSTURE_CERTIFICATE_BINDING_MISMATCH');
    expect(store.reports).toHaveLength(0);
    expect(store.audits.at(-1)).toMatchObject({ result: 'denied', actor_id: 'device-posture-ingress' });
    await app.close();
  });

  it('denies generation cursor access without the registered device certificate', async () => {
    const store = new PostureStore();
    const app = await testApp(store);

    const response = await app.inject({
      method: 'GET',
      url: `/devices/${deviceId}/posture/check-ins`,
    });

    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_REQUIRED');
    expect(store.audits.at(-1)).toMatchObject({
      action: 'device_posture.status_read',
      result: 'denied',
      details: { error_code: 'DEVICE_CERTIFICATE_REQUIRED' },
    });
    await app.close();
  });

  it('rejects raw network or hardware identifiers at the closed API schema', async () => {
    const store = new PostureStore();
    const app = await testApp(store);
    const payload = checkIn(1) as ReturnType<typeof checkIn> & { measurements: ReturnType<typeof measurements> & { mac_address: string } };
    payload.measurements.mac_address = '00:11:22:33:44:55';
    const response = await app.inject({
      method: 'POST',
      url: `/devices/${deviceId}/posture/check-ins`,
      headers: certificateHeaders,
      payload,
    });
    expect(response.statusCode).toBe(400);
    expect(response.json().error.code).toBe('VALIDATION_ERROR');
    expect(store.reports).toHaveLength(0);
    await app.close();
  });

  it('acknowledges a finding without silently restoring device access', async () => {
    const store = new PostureStore();
    const app = await testApp(store);
    await app.inject({ method: 'POST', url: `/devices/${deviceId}/posture/check-ins`, headers: certificateHeaders, payload: checkIn(1) });
    await app.inject({ method: 'POST', url: `/devices/${deviceId}/posture/check-ins`, headers: certificateHeaders, payload: checkIn(2, hash('9')) });
    const finding = store.findings.find((item) => item.disposition === 'auto_quarantine')!;

    const blank = await app.inject({
      method: 'POST',
      url: `/devices/${deviceId}/posture/findings/${finding.id}/acknowledge`,
      payload: { expected_version: finding.version, note: '   ' },
    });
    expect(blank.statusCode).toBe(422);
    expect(blank.json().error.code).toBe('POSTURE_ACKNOWLEDGEMENT_NOTE_REQUIRED');

    const response = await app.inject({
      method: 'POST',
      url: `/devices/${deviceId}/posture/findings/${finding.id}/acknowledge`,
      payload: { expected_version: finding.version, note: 'Physical custody review opened under SEC-1042.' },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      finding: { status: 'acknowledged', acknowledged_by: adminId },
      device_state_changed: false,
    });
    expect(response.json().guidance).toMatch(/re-enrollment before restoring access/u);
    expect(store.device).toMatchObject({ status: 'quarantined', posture_state: 'noncompliant' });
    await app.close();
  });
});
