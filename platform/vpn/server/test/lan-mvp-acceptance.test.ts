import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import cookie from '@fastify/cookie';
import Fastify, { type FastifyInstance } from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import type { AppConfig } from '../src/config.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerDemoOnboardingRoutes } from '../src/routes/demo-onboarding.js';
import { registerIntegrationRoutes } from '../src/routes/integrations.js';
import type { ControlPlaneStore } from '../src/store/types.js';
import type {
  Application,
  DemoOidcAccessToken,
  Device,
  DevicePostureReport,
  DeviceTunnelCredential,
  GatewayRuntimeState,
  Identity,
  Policy,
  Principal,
} from '../src/types.js';

const userAId = '11111111-1111-4111-8111-111111111111';
const userBId = '22222222-2222-4222-8222-222222222222';
const deviceAId = '33333333-3333-4333-8333-333333333333';
const deviceBId = '44444444-4444-4444-8444-444444444444';
const assignedApplicationId = '55555555-5555-4555-8555-555555555555';
const unassignedApplicationId = '66666666-6666-4666-8666-666666666666';
const policyId = '77777777-7777-4777-8777-777777777777';
const clientSessionId = '88888888-8888-4888-8888-888888888888';
const providerSessionId = '99999999-9999-4999-8999-999999999999';
const now = new Date().toISOString();
const certificate = readFileSync(
  join(process.cwd(), 'test', 'fixtures', 'proxy-client-cert.crt'),
  'utf8',
);
const certificateThumbprint = new X509Certificate(certificate)
  .fingerprint256.replaceAll(':', '').toLowerCase();
const mtlsHeaders = {
  'x-st-client-cert-verified': 'SUCCESS',
  'x-st-client-cert': encodeURIComponent(certificate),
};

function identity(id: string, username: string): Identity {
  return {
    id,
    username,
    display_name: username,
    kind: 'user',
    status: 'active',
    groups: [],
    roles: [],
    attributes: {},
    version: 1,
    created_at: now,
    updated_at: now,
  };
}

function device(id: string, suffix: string): Device {
  return {
    id,
    external_id: `lan-device-${suffix}`,
    hostname: `lan-device-${suffix}.test`,
    serial_number: `SERIAL-${suffix}`,
    owner_identity_id: null,
    device_group: 'lan-demo',
    certificate_serial: `10${suffix}`,
    certificate_status: 'valid',
    certificate_not_before: new Date(Date.now() - 60_000).toISOString(),
    certificate_not_after: new Date(Date.now() + 3_600_000).toISOString(),
    certificate_revoked_at: null,
    posture_state: 'compliant',
    status: 'active',
    attributes: { onboarding_workflow: 'lan-demo' },
    last_seen_at: now,
    version: 1,
    created_at: now,
    updated_at: now,
  };
}

function application(id: string, name: string, vip: string, port: number): Application {
  return {
    id,
    name,
    fqdn: `${name.toLowerCase().replaceAll(' ', '-')}.campus.internal`,
    business_owner: 'Demo',
    technical_owner: 'Demo',
    criticality: 'medium',
    status: 'published',
    vip_address: vip,
    listener_protocol: 'tcp',
    listener_port: port,
    backends: [{ name: `${name} backend`, host: '10.81.0.20', port: port + 1000, protocol: 'https' }],
    tls_mode: 'reencrypt',
    certificate_profile: 'demo-server-tls',
    logging_profile: 'full',
    metadata: {},
    version: 1,
    created_at: now,
    updated_at: now,
  };
}

function principal(identityId: string, selectedDeviceId: string): Principal {
  return {
    auth_type: 'session',
    id: identityId,
    subject: identityId,
    roles: [],
    permissions: [],
    session_id: clientSessionId,
    auth_epoch: 1,
    authentication_methods: ['pwd', 'totp'],
    authenticated_at: now,
    mfa_authenticated_at: now,
    admin_device_id: selectedDeviceId,
  };
}

interface FixtureState {
  identities: Map<string, Identity>;
  devices: Map<string, Device>;
  policies: Policy[];
  presentedDeviceId: string;
  currentPrincipal: Principal;
  credentialStatus: DeviceTunnelCredential['status'];
  sessionActive: boolean;
  accessTokenActive: boolean;
  revokedSessionIds: string[];
  gatewayAccepting: boolean;
  postureReports: Map<string, DevicePostureReport>;
}

function postureReport(deviceId: string): DevicePostureReport {
  const receivedAt = new Date().toISOString();
  return {
    id: deviceId === deviceAId
      ? 'abababab-abab-4bab-8bab-abababababab'
      : 'cdcdcdcd-cdcd-4dcd-8dcd-cdcdcdcdcdcd',
    device_id: deviceId,
    generation: 1,
    nonce_sha256: deviceId === deviceAId ? 'a'.repeat(64) : 'b'.repeat(64),
    certificate_thumbprint_sha256: certificateThumbprint,
    observed_at: receivedAt,
    received_at: receivedAt,
    compared_to_report_id: null,
    report_sha256: deviceId === deviceAId ? 'c'.repeat(64) : 'd'.repeat(64),
    measurements: {},
    assessment: 'healthy',
    auto_quarantined: false,
    correlation_id: deviceId === deviceAId ? 'e'.repeat(32) : 'f'.repeat(32),
    created_at: receivedAt,
  };
}

async function fixture(): Promise<{ app: FastifyInstance; state: FixtureState }> {
  const applications = [
    application(assignedApplicationId, 'Assigned App', '10.81.0.10', 8444),
    application(unassignedApplicationId, 'Other App', '10.81.0.11', 9444),
  ];
  const state: FixtureState = {
    identities: new Map([
      [userAId, identity(userAId, 'user.a')],
      [userBId, identity(userBId, 'user.b')],
    ]),
    devices: new Map([
      [deviceAId, device(deviceAId, 'A')],
      [deviceBId, device(deviceBId, 'B')],
    ]),
    policies: [{
      id: policyId,
      application_id: assignedApplicationId,
      name: 'user-a-device-a-only',
      description: 'Exact LAN MVP acceptance assignment',
      effect: 'allow',
      priority: 100,
      enabled: true,
      principal_mode: 'SELECTED_IDENTITIES',
      allowed_identity_ids: [userAId],
      allowed_user_groups: [],
      allowed_device_ids: [deviceAId],
      allowed_device_groups: [],
      allowed_source_zones: ['demo-tunnel'],
      required_posture: 'compliant',
      require_mfa: true,
      session_ttl_seconds: 600,
      conditions: {},
      version: 1,
      created_at: now,
      updated_at: now,
    }],
    presentedDeviceId: deviceAId,
    currentPrincipal: principal(userAId, deviceAId),
    credentialStatus: 'active',
    sessionActive: true,
    accessTokenActive: true,
    revokedSessionIds: [],
    gatewayAccepting: true,
    postureReports: new Map([
      [deviceAId, postureReport(deviceAId)],
      [deviceBId, postureReport(deviceBId)],
    ]),
  };
  const accessToken: DemoOidcAccessToken = {
    provider_session_id: providerSessionId,
    client_session_id: clientSessionId,
    identity_id: userAId,
    device_id: deviceAId,
    client_id: 'secure-transmission-windows',
    expires_at: new Date(Date.now() + 600_000).toISOString(),
    revoked_at: null,
    created_at: now,
  };
  const store = {
    getIdentity: async (id: string) => state.identities.get(id) ?? null,
    getDevice: async (id: string) => state.devices.get(id) ?? null,
    getLatestDevicePostureReport: async (id: string) => state.postureReports.get(id) ?? null,
    findDeviceTunnelCredentialByThumbprint: async (thumbprint: string) => {
      if (thumbprint !== certificateThumbprint) return null;
      return {
        device_id: state.presentedDeviceId,
        certificate_thumbprint_sha256: certificateThumbprint,
        public_key_spki_sha256: null,
        status: state.credentialStatus,
        not_before: new Date(Date.now() - 60_000).toISOString(),
        not_after: new Date(Date.now() + 3_600_000).toISOString(),
        revoked_at: state.credentialStatus === 'active' ? null : now,
        version: 1,
        created_at: now,
        updated_at: now,
      } satisfies DeviceTunnelCredential;
    },
    listApplications: async () => ({ items: applications, total: applications.length, page: 1, page_size: 100 }),
    getLatestPqcCapabilityEvidence: async () => null,
    getApplication: async (id: string) => applications.find((item) => item.id === id) ?? null,
    listPoliciesForApplication: async (id: string) => state.policies.filter((item) => item.application_id === id),
    listGatewayRuntimeStates: async () => [{
      gateway_id: 'gateway-a',
      desired_state: 'active',
      reported_state: 'ready',
      reported_accepting_new_sessions: state.gatewayAccepting,
      active_sessions: 1,
      maximum_sessions: 100,
      policy_generation: 27,
      policy_epoch: 3,
      firewall_generation: 27,
      service_token_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      last_heartbeat_at: new Date(Date.now() - 1_000).toISOString(),
      lease_expires_at: new Date(Date.now() + 60_000).toISOString(),
      heartbeat_sequence: 9,
      control_version: 2,
      updated_at: now,
    } satisfies GatewayRuntimeState],
    findDemoOidcAccessTokenByHash: async () => state.accessTokenActive ? accessToken : null,
    revokeSession: async (id: string) => {
      state.revokedSessionIds.push(id);
      if (id === clientSessionId) state.sessionActive = false;
      return true;
    },
    revokeDemoOidcAccessToken: async () => {
      state.accessTokenActive = false;
      return true;
    },
  } as unknown as ControlPlaneStore;
  const guard = {
    authenticate: async (request: { principal: Principal | null }) => {
      if (!state.sessionActive) throw new DomainError('UNAUTHENTICATED', 'Authentication required', 401);
      request.principal = state.currentPrincipal;
    },
    require: () => async (request: { principal: Principal | null }) => {
      if (!state.sessionActive) throw new DomainError('UNAUTHENTICATED', 'Authentication required', 401);
      request.principal = state.currentPrincipal;
    },
  } as unknown as AuthGuard;
  const audit = {
    mutateForPrincipal: async <T>(
      _principal: Principal,
      _input: unknown,
      operation: (transaction: ControlPlaneStore) => Promise<T>,
    ) => operation(store),
  } as unknown as AuditService;
  const config = {
    env: 'test',
    demoBootstrapEnabled: true,
    sessionSecret: 'acceptance-session-secret-with-at-least-32-bytes',
    cookieSecure: true,
    demoOidcProvider: {},
    tunnelBroker: {
      trustMtlsProxyHeaders: true,
      mtlsProxyCidrs: ['127.0.0.1/32'],
      sourceZone: 'demo-tunnel',
      gatewayEndpoints: [{ gatewayId: 'gateway-a', protocol: 'ikev2', host: 'vpn.test.internal', port: 500 }],
    },
  } as unknown as AppConfig;
  const app = Fastify({ logger: false });
  await app.register(cookie);
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DomainError) {
      return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
    }
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR', message: String(error) } });
  });
  await registerIntegrationRoutes(app, { config, store, audit, guard });
  await registerDemoOnboardingRoutes(app, { config, store, guard, audit });
  return { app, state };
}

function selectContext(state: FixtureState, identityId: string, selectedDeviceId: string): void {
  state.presentedDeviceId = selectedDeviceId;
  state.currentPrincipal = principal(identityId, selectedDeviceId);
}

async function catalog(app: FastifyInstance): Promise<{ status: number; ids: string[] }> {
  const response = await app.inject({ method: 'GET', url: '/client/applications', headers: mtlsHeaders });
  return {
    status: response.statusCode,
    ids: response.statusCode === 200
      ? response.json<{ items: Array<{ applicationId: string }> }>().items.map((item) => item.applicationId)
      : [],
  };
}

const openApps: FastifyInstance[] = [];
afterEach(async () => Promise.all(openApps.splice(0).map((app) => app.close())));

describe('two-user/two-device LAN MVP acceptance contract', () => {
  it('returns only User A application to User A on assigned Device A', async () => {
    const value = await fixture(); openApps.push(value.app);
    selectContext(value.state, userAId, deviceAId);
    expect(await catalog(value.app)).toEqual({ status: 200, ids: [assignedApplicationId] });
  });

  it('requires a recent certificate-bound posture report for catalog and binding access', async () => {
    const value = await fixture(); openApps.push(value.app);
    selectContext(value.state, userAId, deviceAId);
    value.state.postureReports.delete(deviceAId);
    const missing = await value.app.inject({
      method: 'GET',
      url: '/client/applications',
      headers: mtlsHeaders,
    });
    expect(missing.statusCode).toBe(403);
    expect(missing.json().error.code).toBe('DEVICE_POSTURE_REPORT_REQUIRED');

    value.state.postureReports.set(deviceAId, {
      ...postureReport(deviceAId),
      observed_at: new Date(Date.now() - 901_000).toISOString(),
      received_at: new Date(Date.now() - 901_000).toISOString(),
    });
    const stale = await value.app.inject({
      method: 'GET',
      url: `/application-access-bindings/${assignedApplicationId}`,
      headers: mtlsHeaders,
    });
    expect(stale.statusCode).toBe(403);
    expect(stale.json().error.code).toBe('DEVICE_POSTURE_REPORT_STALE');
  });

  it('reports only live synchronized gateway generations and fails closed when no gateway is accepting', async () => {
    const value = await fixture(); openApps.push(value.app);
    selectContext(value.state, userAId, deviceAId);
    const available = await value.app.inject({ method: 'GET', url: '/client/applications', headers: mtlsHeaders });
    expect(available.statusCode).toBe(200);
    expect(available.json().items[0]).toMatchObject({
      applicationId: assignedApplicationId,
      policyGeneration: 27,
      firewallGeneration: 27,
      state: 'available',
      supportCode: 'GATEWAY_READY_POLICY_MATCHED',
    });

    value.state.gatewayAccepting = false;
    const unavailableCatalog = await value.app.inject({ method: 'GET', url: '/client/applications', headers: mtlsHeaders });
    const unavailableBinding = await value.app.inject({
      method: 'GET',
      url: `/application-access-bindings/${assignedApplicationId}`,
      headers: mtlsHeaders,
    });
    expect(unavailableCatalog.statusCode).toBe(503);
    expect(unavailableCatalog.json().error.code).toBe('NO_HEALTHY_GATEWAY');
    expect(unavailableBinding.statusCode).toBe(503);
    expect(unavailableBinding.json().error.code).toBe('NO_HEALTHY_GATEWAY');
  });

  it('denies the assigned application to User B on the same device', async () => {
    const value = await fixture(); openApps.push(value.app);
    selectContext(value.state, userBId, deviceAId);
    expect(await catalog(value.app)).toEqual({ status: 200, ids: [] });
    const binding = await value.app.inject({
      method: 'GET',
      url: `/application-access-bindings/${assignedApplicationId}`,
      headers: mtlsHeaders,
    });
    expect(binding.statusCode).toBe(403);
  });

  it('denies Device B until its exact device id is assigned, then removes access again', async () => {
    const value = await fixture(); openApps.push(value.app);
    selectContext(value.state, userAId, deviceBId);
    expect(await catalog(value.app)).toEqual({ status: 200, ids: [] });
    value.state.policies[0]!.allowed_device_ids.push(deviceBId);
    expect(await catalog(value.app)).toEqual({ status: 200, ids: [assignedApplicationId] });
    value.state.policies[0]!.allowed_device_ids = [deviceAId];
    expect(await catalog(value.app)).toEqual({ status: 200, ids: [] });
  });

  it.each([
    ['assignment removal', (state: FixtureState) => { state.policies = []; }, 200],
    ['identity disable', (state: FixtureState) => {
      state.identities.set(userAId, { ...state.identities.get(userAId)!, status: 'disabled' });
    }, 200],
    ['device quarantine', (state: FixtureState) => {
      state.devices.set(deviceAId, { ...state.devices.get(deviceAId)!, status: 'quarantined' });
    }, 422],
    ['certificate revocation', (state: FixtureState) => { state.credentialStatus = 'revoked'; }, 403],
  ] as const)('removes catalog authorization on %s within five seconds', async (_name, mutate, expectedStatus) => {
    const value = await fixture(); openApps.push(value.app);
    selectContext(value.state, userAId, deviceAId);
    expect(await catalog(value.app)).toEqual({ status: 200, ids: [assignedApplicationId] });
    const started = performance.now();
    mutate(value.state);
    const result = await catalog(value.app);
    expect(performance.now() - started).toBeLessThanOrEqual(5_000);
    expect(result.status).toBe(expectedStatus);
    expect(result.ids).toEqual([]);
  });

  it('revokes both authentication sessions and the access token on signout', async () => {
    const value = await fixture(); openApps.push(value.app);
    const bearer = 'a'.repeat(64);
    const started = performance.now();
    const signout = await value.app.inject({
      method: 'POST',
      url: '/client/session/signout',
      headers: { ...mtlsHeaders, authorization: `Bearer ${bearer}` },
    });
    expect(performance.now() - started).toBeLessThanOrEqual(5_000);
    expect(signout.statusCode, signout.body).toBe(200);
    expect(signout.json()).toEqual({ signed_out: true, portal_uri: '/access/?prompt=login' });
    expect(value.state.revokedSessionIds).toEqual([clientSessionId, providerSessionId]);
    expect(value.state.accessTokenActive).toBe(false);
    expect((await catalog(value.app)).status).toBe(401);
  });
});
