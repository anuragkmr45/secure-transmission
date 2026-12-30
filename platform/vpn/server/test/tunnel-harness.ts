import { generateKeyPairSync, randomBytes, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { AuditService } from '../src/audit/service.js';
import { canonicalJson } from '../src/audit/canonical.js';
import { deriveCsrfToken } from '../src/auth/crypto.js';
import { buildApp } from '../src/app.js';
import type { AppConfig } from '../src/config.js';
import {
  createGatewayPolicyEnvelope,
  GATEWAY_POLICY_SIGNATURE_CONTEXT,
} from '../src/domain/gateway-policy-snapshot.js';
import type {
  ControlPlaneStore,
  CreateGatewayPolicySnapshotInput,
  CreateTunnelAssertionRecordInput,
  RedeemTunnelAssertionAndCreateSessionInput,
  RecordDeviceCertificateGenerationInput,
  SessionPrincipalRecord,
  UpsertDeviceTunnelCredentialInput,
} from '../src/store/types.js';
import type {
  Application,
  Device,
  DeviceCertificateGeneration,
  DevicePostureReport,
  DeviceTunnelCredential,
  Identity,
  Policy,
  TunnelAssertionRecord,
  GatewayPolicyTuple,
  GatewayPolicySnapshotRecord,
  GatewayRuntimeState,
  TunnelRevocationEvent,
  TunnelSession,
} from '../src/types.js';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const { privateKey: firewallPrivateKey, publicKey: firewallPublicKey } = generateKeyPairSync('ed25519');
const sessionId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const identityId = '11111111-1111-4111-8111-111111111111';
const deviceId = '22222222-2222-4222-8222-222222222222';
const tunnelInstanceId = '33333333-3333-4333-8333-333333333333';
const serviceTokenId = '44444444-4444-4444-8444-444444444444';
const proxyClientCertificate = readFileSync(
  new URL('./fixtures/proxy-client-cert.crt', import.meta.url),
  'utf8',
);
const thumbprint = new X509Certificate(proxyClientCertificate).fingerprint256.replaceAll(':', '').toLowerCase();
const tunnelIp = '10.90.10.21';
const sessionSecret = 'session-secret-with-at-least-32-bytes';
const now = new Date();
const testMlDsa65ProviderCommand = JSON.stringify([
  process.execPath,
  fileURLToPath(new URL('./fixtures/ml-dsa65-provider.mjs', import.meta.url)),
]);
const malformedSessionResponseTestTimeoutMs = 15_000;
const verifiedCertificateHeaders = {
  'x-st-client-cert-verified': 'SUCCESS',
  'x-st-client-cert': encodeURIComponent(proxyClientCertificate),
};
const gatewayHeaders = {
  authorization: 'Bearer st_service_test_gateway_token_abcdefghijklmnopqrstuvwxyz',
  ...verifiedCertificateHeaders,
};

function postureReport(receivedAt = new Date().toISOString()): DevicePostureReport {
  return {
    id: '12121212-1212-4212-8212-121212121212',
    device_id: deviceId,
    generation: 1,
    nonce_sha256: '1'.repeat(64),
    certificate_thumbprint_sha256: thumbprint,
    observed_at: receivedAt,
    received_at: receivedAt,
    compared_to_report_id: null,
    report_sha256: '2'.repeat(64),
    measurements: {},
    assessment: 'healthy',
    auto_quarantined: false,
    correlation_id: '3'.repeat(32),
    created_at: receivedAt,
  };
}

function v2TunnelAssertionSigning(): NonNullable<AppConfig['tunnelBroker']>['tunnelAssertionSigning'] {
  return {
    format: 'v2',
    acceptanceMode: 'ga',
    mlDsa65KeyId: 'tunnel-assertion-ml-dsa-current',
    acceptedMlDsa65KeyIds: ['tunnel-assertion-ml-dsa-current', 'tunnel-assertion-ml-dsa-next'],
    mlDsa65ProviderCommand: testMlDsa65ProviderCommand,
  };
}

function currentGatewayPolicyRuntimeState(): GatewayRuntimeState {
  return {
    gateway_id: 'gateway-rack-a-01',
    desired_state: 'active',
    reported_state: 'ready',
    reported_accepting_new_sessions: true,
    active_sessions: 0,
    maximum_sessions: 300,
    policy_generation: 42,
    policy_epoch: 1,
    firewall_generation: 42,
    service_token_id: serviceTokenId,
    last_heartbeat_at: now.toISOString(),
    lease_expires_at: new Date(now.getTime() + 3_600_000).toISOString(),
    heartbeat_sequence: 1,
    control_version: 1,
    updated_at: now.toISOString(),
  };
}

const identity: Identity = {
  id: identityId,
  username: 'vpn.user',
  display_name: 'VPN User',
  kind: 'user',
  status: 'active',
  groups: ['Finance'],
  roles: [],
  attributes: {},
  version: 1,
  created_at: now.toISOString(),
  updated_at: now.toISOString(),
};

const device: Device = {
  id: deviceId,
  external_id: 'vpn-device-01',
  hostname: 'vpn-device-01.test',
  serial_number: 'VPN-DEVICE-01',
  owner_identity_id: identityId,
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

const sessionRecord: SessionPrincipalRecord = {
  identity,
  identity_auth_epoch: 7,
  session: {
    id: sessionId,
    identity_id: identityId,
    auth_epoch: 7,
    roles: [],
    authentication_methods: ['pwd', 'totp'],
    authenticated_at: now.toISOString(),
    mfa_authenticated_at: now.toISOString(),
    admin_device_id: null,
    expires_at: new Date(now.getTime() + 3_600_000).toISOString(),
    revoked_at: null,
  },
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

const protectedApplication: Application = {
  id: '77777777-7777-4777-8777-777777777777',
  name: 'Finance Portal',
  fqdn: 'finance.example.test',
  business_owner: 'Finance',
  technical_owner: 'Platform',
  criticality: 'high',
  status: 'published',
  vip_address: '10.80.0.20',
  listener_protocol: 'tcp',
  listener_port: 443,
  backends: [{
    name: 'finance-web-1',
    host: '10.80.1.20',
    port: 8443,
    protocol: 'https',
    health_check_path: '/health',
  }],
  tls_mode: 'reencrypt',
  certificate_profile: 'internal-web',
  logging_profile: 'standard',
  metadata: {},
  version: 1,
  created_at: now.toISOString(),
  updated_at: now.toISOString(),
};

const allowPolicy: Policy = {
  id: '88888888-8888-4888-8888-888888888888',
  application_id: protectedApplication.id,
  name: 'Allow managed compliant MFA device',
  description: 'Test policy for tunnel gateway tuple materialization.',
  effect: 'allow',
  priority: 100,
  enabled: true,
  principal_mode: 'ANY_AUTHENTICATED_ON_DEVICE',
  allowed_identity_ids: [],
  allowed_user_groups: [],
  allowed_device_ids: [deviceId],
  allowed_device_groups: [],
  allowed_source_zones: ['managed_clients'],
  required_posture: 'compliant',
  require_mfa: true,
  session_ttl_seconds: 3600,
  conditions: {},
  version: 1,
  created_at: now.toISOString(),
  updated_at: now.toISOString(),
};

function dependencies(
  gatewayCertificateThumbprint = thumbprint,
  options: {
    administrator?: boolean;
    includeApplicationAccess?: boolean;
    latestArtifactGeneration?: number;
    sessionPatch?: Partial<SessionPrincipalRecord['session']>;
    tunnelAssertionSigning?: NonNullable<AppConfig['tunnelBroker']>['tunnelAssertionSigning'];
    postureReport?: DevicePostureReport | null;
  } = {},
) {
  let assertion: TunnelAssertionRecord | null = null;
  let gatewayPolicySnapshot: GatewayPolicySnapshotRecord | null = null;
  let gatewayPolicyEpoch = 1;
  let nextGatewayPolicyGeneration = 1;
  let gatewayPolicyMaterialReads = 0;
  let registeredDevice = device;
  let registeredCredential: DeviceTunnelCredential | null = credential;
  let certificateGeneration: DeviceCertificateGeneration | null = {
    certificate_serial: device.certificate_serial,
    device_id: device.id,
    certificate_thumbprint_sha256: credential.certificate_thumbprint_sha256,
    public_key_spki_sha256: credential.public_key_spki_sha256,
    status: 'active',
    not_before: credential.not_before,
    not_after: credential.not_after,
    revoked_at: null,
    version: 1,
    created_at: now.toISOString(),
    updated_at: now.toISOString(),
  };
  let latestPostureReport: DevicePostureReport | null = options.postureReport === undefined
    ? postureReport()
    : options.postureReport;
  const tunnelSessions: TunnelSession[] = [];
  let tunnelSessionTerminationAttempts = 0;
  let sessionResponsePatch: Partial<TunnelSession> | null = null;
  let gatewayHeartbeatCredentialActive = true;
  const auditEvents: Array<{ action?: string; result?: string }> = [];
  let revocationPage: { items: TunnelRevocationEvent[]; next_sequence: number } | unknown | null = null;
  let gatewayRuntimeLookupOverride: GatewayRuntimeState | null | undefined;
  let gatewayRuntimeListOverride: GatewayRuntimeState[] | null = null;
  let gatewayRuntimeState: GatewayRuntimeState = {
    gateway_id: 'gateway-rack-a-01',
    desired_state: 'active',
    reported_state: 'ready',
    reported_accepting_new_sessions: true,
    active_sessions: 0,
    maximum_sessions: 300,
    policy_generation: 42,
    policy_epoch: 1,
    firewall_generation: 42,
    service_token_id: serviceTokenId,
    last_heartbeat_at: new Date().toISOString(),
    lease_expires_at: new Date(Date.now() + 3_600_000).toISOString(),
    heartbeat_sequence: 1,
    control_version: 1,
    updated_at: new Date().toISOString(),
  };
  const store = {
    close: async () => undefined,
    ping: async () => true,
    getAppliedMigrations: async () => ({}),
    findSessionByTokenHash: async () => {
      const patchedSession = {
        ...sessionRecord.session,
        ...options.sessionPatch,
      };
      return {
        ...sessionRecord,
        session: {
          ...patchedSession,
          roles: options.administrator ? ['admin'] : patchedSession.roles,
        },
      };
    },
    findServiceTokenByHash: async () => ({
      id: serviceTokenId,
      name: 'gateway-a',
      roles: [],
      permissions: ['tunnel:redeem', 'tunnel:policy', 'tunnel:heartbeat', 'tunnel:events'],
      gateway_id: 'gateway-rack-a-01',
      mtls_certificate_thumbprint_sha256: gatewayCertificateThumbprint,
      expires_at: new Date(now.getTime() + 3_600_000).toISOString(),
      last_used_at: null,
      revoked_at: null,
      created_by: identityId,
      created_at: now.toISOString(),
      active: true,
    }),
    touchServiceToken: async () => undefined,
    findDeviceTunnelCredentialByThumbprint: async (value: string) => (
      value === thumbprint ? registeredCredential : null
    ),
    getDeviceTunnelCredential: async (value: string) => value === deviceId ? registeredCredential : null,
    upsertDeviceTunnelCredential: async (
      value: string,
      input: UpsertDeviceTunnelCredentialInput,
    ) => {
      if (value !== deviceId) return null;
      if (input.expected_version !== undefined && registeredCredential?.version !== input.expected_version) return null;
      registeredCredential = {
        device_id: value,
        certificate_thumbprint_sha256: input.certificate_thumbprint_sha256,
        public_key_spki_sha256: input.public_key_spki_sha256,
        status: input.status,
        not_before: input.not_before,
        not_after: input.not_after,
        revoked_at: input.revoked_at,
        version: input.expected_version === undefined ? 1 : (registeredCredential?.version ?? 0) + 1,
        created_at: registeredCredential?.created_at ?? now.toISOString(),
        updated_at: now.toISOString(),
      };
      return registeredCredential;
    },
    recordDeviceCertificateGeneration: async (
      value: string,
      input: RecordDeviceCertificateGenerationInput,
    ) => {
      if (value !== deviceId || certificateGeneration !== null) return null;
      certificateGeneration = {
        ...input,
        device_id: value,
        version: 1,
        created_at: now.toISOString(),
        updated_at: now.toISOString(),
      };
      return certificateGeneration;
    },
    getDevice: async (value: string) => value === deviceId ? registeredDevice : null,
    getLatestDevicePostureReport: async (value: string) => value === deviceId ? latestPostureReport : null,
    getIdentity: async (value: string) => value === identityId ? identity : null,
    getApplication: async (value: string) => value === protectedApplication.id ? protectedApplication : null,
    listPoliciesForApplication: async (value: string) => value === protectedApplication.id ? [allowPolicy] : [],
    getLatestArtifactGeneration: async () => options.latestArtifactGeneration ?? 42,
    getGatewayRuntimeState: async (gatewayId: string) => (
      gatewayRuntimeLookupOverride !== undefined
        ? gatewayRuntimeLookupOverride
        : gatewayId === gatewayRuntimeState.gateway_id ? gatewayRuntimeState : null
    ),
    listGatewayRuntimeStates: async () => gatewayRuntimeListOverride ?? [gatewayRuntimeState],
    heartbeatGatewayRuntime: async (input: {
      gateway_id: string;
      service_token_id: string;
      reported_state: GatewayRuntimeState['reported_state'];
      reported_accepting_new_sessions: boolean;
      active_sessions: number;
      maximum_sessions: number;
      policy_generation: number;
      policy_epoch: number;
      firewall_generation: number;
    }) => {
      if (!gatewayHeartbeatCredentialActive) return null;
      const generationRegressed = input.policy_generation < gatewayRuntimeState.policy_generation
        || input.policy_epoch < gatewayRuntimeState.policy_epoch
        || input.firewall_generation < gatewayRuntimeState.firewall_generation;
      gatewayRuntimeState = {
        ...gatewayRuntimeState,
        gateway_id: input.gateway_id,
        service_token_id: input.service_token_id,
        reported_state: generationRegressed ? 'degraded' : input.reported_state,
        reported_accepting_new_sessions: generationRegressed ? false : input.reported_accepting_new_sessions,
        active_sessions: input.active_sessions,
        maximum_sessions: input.maximum_sessions,
        policy_generation: Math.max(gatewayRuntimeState.policy_generation, input.policy_generation),
        policy_epoch: Math.max(gatewayRuntimeState.policy_epoch, input.policy_epoch),
        firewall_generation: Math.max(gatewayRuntimeState.firewall_generation, input.firewall_generation),
        last_heartbeat_at: new Date().toISOString(),
        lease_expires_at: new Date(Date.now() + 15_000).toISOString(),
        heartbeat_sequence: gatewayRuntimeState.heartbeat_sequence + 1,
        updated_at: new Date().toISOString(),
      };
      return gatewayRuntimeState;
    },
    setGatewayDesiredState: async (
      gatewayId: string,
      desiredState: GatewayRuntimeState['desired_state'],
      expectedControlVersion: number,
    ) => {
      if (
        gatewayId !== gatewayRuntimeState.gateway_id
        || gatewayRuntimeState.control_version !== expectedControlVersion
      ) return null;
      const reactivating = desiredState === 'active' && gatewayRuntimeState.desired_state !== 'active';
      gatewayRuntimeState = {
        ...gatewayRuntimeState,
        desired_state: desiredState,
        ...(reactivating ? {
          reported_state: 'unknown' as const,
          reported_accepting_new_sessions: false,
          service_token_id: null,
          last_heartbeat_at: null,
          lease_expires_at: null,
        } : {}),
        control_version: gatewayRuntimeState.control_version + 1,
        updated_at: new Date().toISOString(),
      };
      return gatewayRuntimeState;
    },
    terminateTunnelSessionsForGateway: async () => 2,
    listTunnelRevocationEvents: async (_gatewayId: string, query: { after_sequence: number }) => (
      revocationPage ?? { items: [], next_sequence: query.after_sequence }
    ) as { items: TunnelRevocationEvent[]; next_sequence: number },
    createTunnelAssertionRecord: async (input: CreateTunnelAssertionRecordInput) => {
      if (gatewayRuntimeState.policy_generation !== input.policy_generation) return null;
      assertion = {
        ...input,
        redeemed_at: null,
        redeemed_by_service_token_id: null,
        created_at: now.toISOString(),
      };
      return assertion;
    },
    redeemTunnelAssertionAndCreateSession: async (input: RedeemTunnelAssertionAndCreateSessionInput) => {
      if (
        !assertion
        || assertion.redeemed_at !== null
        || assertion.id !== input.assertion_id
        || assertion.token_sha256 !== input.token_sha256
        || assertion.gateway_id !== input.gateway_id
        || assertion.application_id !== input.application_id
        || assertion.deployment_change_id !== input.deployment_change_id
        || gatewayRuntimeState.policy_generation !== assertion.policy_generation
      ) return null;
      assertion = {
        ...assertion,
        redeemed_at: new Date().toISOString(),
        redeemed_by_service_token_id: input.gateway_service_token_id,
      };
      const session = {
        id: '55555555-5555-4555-8555-555555555555',
        assertion_id: assertion.id,
        identity_id: assertion.identity_id,
        user_auth_epoch: assertion.user_auth_epoch,
        auth_session_id: assertion.auth_session_id,
        device_id: assertion.device_id,
        application_id: assertion.application_id,
        deployment_change_id: assertion.deployment_change_id ?? null,
        certificate_thumbprint_sha256: assertion.certificate_thumbprint_sha256,
        tunnel_instance_id: assertion.tunnel_instance_id,
        tunnel_ip: input.tunnel_ip,
        gateway_id: assertion.gateway_id,
        gateway_service_token_id: input.gateway_service_token_id,
        authentication_methods: assertion.authentication_methods,
        mfa_authenticated_at: assertion.mfa_authenticated_at,
        policy_generation: assertion.policy_generation,
        source_zone: assertion.source_zone,
        status: 'active',
        started_at: now.toISOString(),
        authorization_expires_at: input.authorization_expires_at,
        lease_expires_at: input.lease_expires_at,
        ...(input.transport === undefined ? {} : { transport: input.transport }),
        last_heartbeat_at: now.toISOString(),
        ended_at: null,
        termination_reason: null,
        version: 1,
        created_at: now.toISOString(),
        updated_at: now.toISOString(),
      } satisfies TunnelSession;
      const returnedSession = sessionResponsePatch === null
        ? session
        : ({ ...session, ...sessionResponsePatch } as TunnelSession);
      tunnelSessions.push(session);
      gatewayPolicyEpoch += 1;
      return returnedSession;
    },
    getTunnelSession: async (value: string) => tunnelSessions.find((session) => session.id === value) ?? null,
    heartbeatTunnelSession: async (
      value: string,
      gatewayId: string,
      gatewayServiceTokenId: string,
      leaseExpiresAt: string,
    ) => {
      const index = tunnelSessions.findIndex((session) => (
        session.id === value
        && session.status === 'active'
        && session.gateway_id === gatewayId
        && session.gateway_service_token_id === gatewayServiceTokenId
      ));
      if (index === -1) return null;
      const current = tunnelSessions[index]!;
      const updated: TunnelSession = {
        ...current,
        lease_expires_at: leaseExpiresAt,
        last_heartbeat_at: new Date().toISOString(),
        version: current.version + 1,
        updated_at: new Date().toISOString(),
      };
      tunnelSessions[index] = updated;
      return updated;
    },
    terminateTunnelSession: async (
      value: string,
      gatewayId: string | null,
      gatewayServiceTokenId: string | null,
      reason: string,
    ) => {
      tunnelSessionTerminationAttempts += 1;
      const index = tunnelSessions.findIndex((session) => (
        session.id === value
        && session.status === 'active'
        && (gatewayId === null || session.gateway_id === gatewayId)
        && (gatewayServiceTokenId === null || session.gateway_service_token_id === gatewayServiceTokenId)
      ));
      if (index === -1) return null;
      const activeSession = tunnelSessions[index];
      if (!activeSession) return null;
      const terminated: TunnelSession = {
        ...activeSession,
        status: 'terminated' as const,
        ended_at: now.toISOString(),
        termination_reason: reason,
        version: activeSession.version + 1,
        updated_at: now.toISOString(),
      };
      tunnelSessions[index] = terminated;
      gatewayPolicyEpoch += 1;
      return terminated;
    },
    getGatewayPolicyEpoch: async () => gatewayPolicyEpoch,
    getGatewayPolicyMaterial: async () => {
      gatewayPolicyMaterialReads += 1;
      return {
        sessions: [...tunnelSessions],
        identities: tunnelSessions.length === 0 ? [] : [identity],
        devices: tunnelSessions.length === 0 ? [] : [registeredDevice],
        credentials: tunnelSessions.length === 0 || registeredCredential === null ? [] : [registeredCredential],
        gateway_tokens: [],
        gateway_runtime_states: [gatewayRuntimeState],
        applications: options.includeApplicationAccess === false ? [] : [protectedApplication],
        policies: options.includeApplicationAccess === false ? [] : [allowPolicy],
      };
    },
    findReusableGatewayPolicySnapshot: async (_gatewayId: string, tupleSha256: string, validAfter: string) => (
      gatewayPolicySnapshot?.tuple_sha256 === tupleSha256
      && gatewayPolicySnapshot.expires_at > validAfter
        ? gatewayPolicySnapshot
        : null
    ),
    nextGatewayPolicyGeneration: async () => nextGatewayPolicyGeneration++,
    createGatewayPolicySnapshot: async (input: CreateGatewayPolicySnapshotInput) => {
      gatewayPolicySnapshot = {
        id: '66666666-6666-4666-8666-666666666666',
        ...input,
        created_at: now.toISOString(),
      };
      return gatewayPolicySnapshot;
    },
    appendAudit: async (input: { action?: string; result?: string }) => {
      auditEvents.push(input);
      return null as never;
    },
    auditedMutation: async (
      input: { action?: string; result?: string },
      _key: string,
      operation: (transaction: ControlPlaneStore) => Promise<unknown>,
    ) => {
      const result = await operation(store as unknown as ControlPlaneStore);
      auditEvents.push(input);
      return result;
    },
    auditedSnapshot: async (_input: unknown, _key: string, operation: (transaction: ControlPlaneStore) => Promise<unknown>) => operation(store as unknown as ControlPlaneStore),
  } as unknown as ControlPlaneStore;
  const config: AppConfig = {
    env: 'test',
    host: '127.0.0.1',
    port: 3000,
    logLevel: 'silent',
    trustProxy: 1,
    cookieSecure: false,
    sessionTtlSeconds: 3600,
    sessionSecret,
    fieldEncryptionKey: 'field-key-with-at-least-thirty-two-bytes',
    migrationsDir: fileURLToPath(new URL('../migrations/', import.meta.url)),
    publicBaseUrl: new URL('http://localhost:3000'),
    policySigning: null,
    releaseArtifactSigning: { format: 'legacy' },
    tunnelBroker: {
      publicOrigin: new URL('https://broker.example.test'),
      signing: {
        privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
        publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
        keyId: 'tunnel-test-key',
      },
      tunnelAssertionSigning: options.tunnelAssertionSigning ?? {
        format: 'legacy',
        acceptanceMode: 'migration',
      },
      firewallSigning: {
        privateKeyPem: firewallPrivateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
        publicKeyPem: firewallPublicKey.export({ type: 'spki', format: 'pem' }).toString(),
        keyId: 'firewall-test-key',
      },
      gatewayIds: ['gateway-rack-a-01'],
      gatewayPools: {
        'gateway-rack-a-01': {
          canonical: '10.90.10.0/24',
          prefix: 24,
          network: 173_672_960,
          broadcast: 173_673_215,
        },
      },
      gatewayProtectedNetworks: {
        'gateway-rack-a-01': {
          canonical: '10.80.0.0/24',
          prefix: 24,
          network: 173_015_040,
          broadcast: 173_015_295,
        },
      },
      gatewayProtectedDnsServers: {
        'gateway-rack-a-01': '10.80.0.53',
      },
      gatewayEndpoints: [
        {
          gatewayId: 'gateway-rack-a-01',
          protocol: 'ikev2',
          host: '192.0.2.10',
          port: 500,
        },
      ],
      gatewayRuntimeHeartbeatTtlSeconds: 15,
      gatewayMaximumSessions: 300,
      sourceZone: 'managed_clients',
      trustMtlsProxyHeaders: true,
      mtlsProxyCidrs: ['127.0.0.1/32'],
      sessionTtlSeconds: 28_800,
      heartbeatLeaseSeconds: 180,
      firewallSnapshotTtlSeconds: 300,
    },
    database: { max: 1, ssl: false, connectionString: 'postgres://unused' },
  };
  return {
    config,
    store,
    audit: new AuditService(store, config.fieldEncryptionKey),
    testState: {
      advanceGatewayPolicyEpoch: () => { gatewayPolicyEpoch += 1; },
      gatewayPolicyMaterialReads: () => gatewayPolicyMaterialReads,
      tunnelSessionTerminationAttempts: () => tunnelSessionTerminationAttempts,
      auditEvents: () => [...auditEvents],
      setDevice: (value: Device) => { registeredDevice = value; },
      setCredential: (value: DeviceTunnelCredential | null) => {
        registeredCredential = value;
        certificateGeneration = value === null ? null : certificateGeneration;
      },
      certificateGeneration: () => certificateGeneration,
      setPostureReport: (value: DevicePostureReport | null) => { latestPostureReport = value; },
      rejectGatewayHeartbeatCredential: () => { gatewayHeartbeatCredentialActive = false; },
      setRevocationPage: (value: unknown) => { revocationPage = value; },
      setGatewayRuntimeLookupOverride: (state: GatewayRuntimeState | null | undefined) => { gatewayRuntimeLookupOverride = state; },
      setGatewayRuntimeListOverride: (states: GatewayRuntimeState[] | null) => { gatewayRuntimeListOverride = states; },
      setGatewayRuntimeState: (state: GatewayRuntimeState) => { gatewayRuntimeState = state; },
      setSessionResponsePatch: (patch: Partial<TunnelSession>) => { sessionResponsePatch = patch; },
      gatewayRuntimeState: () => gatewayRuntimeState,
      tamperReusableGatewayPolicyEnvelope: () => {
        if (!gatewayPolicySnapshot) return;
        gatewayPolicySnapshot = {
          ...gatewayPolicySnapshot,
          envelope: {
            ...gatewayPolicySnapshot.envelope,
            signature: `${
              gatewayPolicySnapshot.envelope.signature.startsWith('A') ? 'B' : 'A'
            }${gatewayPolicySnapshot.envelope.signature.slice(1)}`,
          },
        };
      },
      replaceReusableGatewayPolicyEnvelopeWithSignedTupleMismatch: () => {
        if (!gatewayPolicySnapshot) return;
        const forged = createGatewayPolicyEnvelope({
          gatewayId: gatewayPolicySnapshot.gateway_id,
          generation: gatewayPolicySnapshot.generation,
          policyEpoch: gatewayPolicyEpoch,
          issuedAt: gatewayPolicySnapshot.issued_at,
          expiresAt: gatewayPolicySnapshot.expires_at,
          tuples: [
            {
              sourceIp: '10.90.10.99',
              destinationIp: '10.80.0.20',
              protocol: 'tcp',
              destinationPort: 443,
            },
          ],
          keyId: 'firewall-test-key',
          privateKeyPem: firewallPrivateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
        });
        gatewayPolicySnapshot = {
          ...gatewayPolicySnapshot,
          envelope: forged.envelope,
        };
      },
      replaceReusableGatewayPolicyEnvelopeWithSignedTupleOrderMismatch: () => {
        if (!gatewayPolicySnapshot) return;
        const payload = JSON.parse(
          Buffer.from(gatewayPolicySnapshot.envelope.payload, 'base64url').toString('utf8'),
        ) as {
          tuples?: GatewayPolicyTuple[];
        };
        if (!Array.isArray(payload.tuples) || payload.tuples.length < 2) return;
        payload.tuples = [...payload.tuples].reverse();
        const payloadBytes = Buffer.from(canonicalJson(payload), 'utf8');
        gatewayPolicySnapshot = {
          ...gatewayPolicySnapshot,
          envelope: {
            algorithm: 'Ed25519',
            format: 'secure-transmission.gateway-policy.v1',
            keyId: 'firewall-test-key',
            payload: payloadBytes.toString('base64url'),
            signature: sign(
              null,
              Buffer.concat([GATEWAY_POLICY_SIGNATURE_CONTEXT, payloadBytes]),
              firewallPrivateKey,
            ).toString('base64url'),
          },
        };
      },
    },
  };
}

async function issue(
  app: Awaited<ReturnType<typeof buildApp>>,
  includeCertificate = true,
  origin = 'http://localhost:3000',
  clientNonce = randomBytes(32).toString('base64url'),
) {
  const headers: Record<string, string> = {
    cookie: 'st_session=test-session-value',
    origin,
    'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
  };
  if (includeCertificate) {
    headers['x-st-client-cert-verified'] = 'SUCCESS';
    headers['x-st-client-cert'] = encodeURIComponent(proxyClientCertificate);
  }
  return app.inject({
    method: 'POST',
    url: '/api/v1/tunnel/assertions',
    headers,
    payload: {
      application_id: protectedApplication.id,
      tunnel_instance_id: tunnelInstanceId,
      client_nonce: clientNonce,
      gateway_id: 'gateway-rack-a-01',
    },
  });
}

async function establishApplicationSession(app: Awaited<ReturnType<typeof buildApp>>) {
  const clientNonce = randomBytes(32).toString('base64url');
  const issued = await app.inject({
    method: 'POST',
    url: '/api/v1/tunnel/assertions',
    headers: {
      cookie: 'st_session=test-session-value',
      origin: 'http://localhost:3000',
      'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
      ...verifiedCertificateHeaders,
    },
    payload: {
      application_id: protectedApplication.id,
      tunnel_instance_id: tunnelInstanceId,
      client_nonce: clientNonce,
      gateway_id: 'gateway-rack-a-01',
    },
  });
  if (issued.statusCode !== 200) throw new Error(`test assertion issuance failed: ${issued.statusCode}`);
  const redeemed = await app.inject({
    method: 'POST',
    url: '/api/v1/tunnel/assertions/redeem',
    headers: gatewayHeaders,
    payload: {
      assertion: issued.json().assertion,
      gateway_id: 'gateway-rack-a-01',
      device_id: deviceId,
      application_id: protectedApplication.id,
      certificate_thumbprint_sha256: thumbprint,
      tunnel_instance_id: tunnelInstanceId,
      client_nonce: clientNonce,
      tunnel_ip: tunnelIp,
    },
  });
  if (redeemed.statusCode !== 200) throw new Error(`test assertion redemption failed: ${redeemed.statusCode}`);
  return redeemed.json<{ session_id: string }>();
}


export {
  allowPolicy,
  credential,
  currentGatewayPolicyRuntimeState,
  dependencies,
  device,
  deviceId,
  establishApplicationSession,
  gatewayHeaders,
  identity,
  identityId,
  issue,
  malformedSessionResponseTestTimeoutMs,
  now,
  postureReport,
  protectedApplication,
  serviceTokenId,
  sessionId,
  sessionSecret,
  thumbprint,
  tunnelInstanceId,
  tunnelIp,
  v2TunnelAssertionSigning,
  verifiedCertificateHeaders,
};
