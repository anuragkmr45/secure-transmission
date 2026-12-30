import { generateKeyPairSync, randomBytes, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { AuditService } from '../src/audit/service.js';
import { canonicalJson } from '../src/audit/canonical.js';
import { deriveCsrfToken } from '../src/auth/crypto.js';
import { buildApp } from '../src/app.js';
import type { AppConfig } from '../src/config.js';
import {
  createGatewayPolicyEnvelope,
  GATEWAY_POLICY_SIGNATURE_CONTEXT,
  verifyGatewayPolicyEnvelopeSignature,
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
  join(process.cwd(), 'test', 'fixtures', 'proxy-client-cert.crt'),
  'utf8',
);
const thumbprint = new X509Certificate(proxyClientCertificate).fingerprint256.replaceAll(':', '').toLowerCase();
const tunnelIp = '10.90.10.21';
const sessionSecret = 'session-secret-with-at-least-32-bytes';
const now = new Date();
const testMlDsa65ProviderCommand = JSON.stringify([
  process.execPath,
  join(process.cwd(), 'test', 'fixtures', 'ml-dsa65-provider.mjs'),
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
    migrationsDir: join(process.cwd(), 'migrations'),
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
      client_nonce: randomBytes(32).toString('base64url'),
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
  if (issued.statusCode !== 200) throw new Error(`test assertion issuance failed: ${issued.body}`);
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
  if (redeemed.statusCode !== 200) throw new Error(`test assertion redemption failed: ${redeemed.body}`);
  return redeemed.json<{ session_id: string }>();
}

describe('tunnel assertion routes', () => {
  it('requires a verified device certificate before issuing an assertion', async () => {
    const app = await buildApp(dependencies());
    const response = await issue(app, false);
    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_REQUIRED');
    await app.close();
  });

  it('requires one exact registered and authorized application before issuing an assertion', async () => {
    const app = await buildApp(dependencies());
    const headers = {
      cookie: 'st_session=test-session-value',
      origin: 'http://localhost:3000',
      'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
      ...verifiedCertificateHeaders,
    };
    const base = {
      tunnel_instance_id: tunnelInstanceId,
      client_nonce: randomBytes(32).toString('base64url'),
      gateway_id: 'gateway-rack-a-01',
    };
    const missing = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions',
      headers,
      payload: base,
    });
    expect(missing.statusCode).toBe(400);

    const unknown = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions',
      headers,
      payload: { ...base, application_id: '99999999-9999-4999-8999-999999999999' },
    });
    expect(unknown.statusCode).toBe(403);
    expect(unknown.json().error.code).toBe('APPLICATION_TUNNEL_ACCESS_DENIED');
    await app.close();
  });

  it('rejects certificate identity headers from an untrusted immediate peer', async () => {
    const deps = dependencies();
    deps.config.tunnelBroker!.mtlsProxyCidrs = ['192.0.2.0/24'];
    const app = await buildApp(deps);
    const response = await issue(app);
    expect(response.statusCode).toBe(400);
    expect(response.json().error.code).toBe('UNTRUSTED_MTLS_PROXY');
    await app.close();
  });

  it('requires the same verified mTLS boundary for gateway service calls', async () => {
    const app = await buildApp(dependencies());
    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: {
        authorization: 'Bearer st_service_test_gateway_token_abcdefghijklmnopqrstuvwxyz',
      },
    });
    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_REQUIRED');
    await app.close();
  });

  it('returns a stable empty revocation cursor to the bound gateway', async () => {
    const app = await buildApp(dependencies());
    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/revocations?after_sequence=7&page_size=10',
      headers: gatewayHeaders,
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ items: [], next_sequence: 7 });
    await app.close();
  });

  it('fails closed when revocation stream output is not bound to the gateway principal', async () => {
    const deps = dependencies();
    deps.testState.setRevocationPage({
      items: [{
        sequence: 8,
        session_id: '55555555-5555-4555-8555-555555555555',
        gateway_id: 'gateway-rack-b-02',
        tunnel_ip: '10.90.10.21',
        reason: 'device_revoked',
        occurred_at: now.toISOString(),
      }],
      next_sequence: 8,
    });
    const app = await buildApp(deps);
    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/revocations?after_sequence=7&page_size=10',
      headers: gatewayHeaders,
    });
    expect(response.statusCode).toBe(500);
    expect(response.json().error.code).toBe('INVALID_TUNNEL_REVOCATION_PAGE');
    await app.close();
  });

  it('fails closed when revocation stream output carries unsupported members', async () => {
    for (const page of [
      {
        items: [],
        next_sequence: 7,
        injected_admin_override: true,
      },
      {
        items: [{
          sequence: 8,
          session_id: '55555555-5555-4555-8555-555555555555',
          gateway_id: 'gateway-rack-a-01',
          tunnel_ip: '10.90.10.21',
          reason: 'device_revoked',
          occurred_at: now.toISOString(),
          injected_admin_override: true,
        }],
        next_sequence: 8,
      },
    ]) {
      const deps = dependencies();
      deps.testState.setRevocationPage(page);
      const app = await buildApp(deps);
      const response = await app.inject({
        method: 'GET',
        url: '/api/v1/tunnel/revocations?after_sequence=7&page_size=10',
        headers: gatewayHeaders,
      });
      expect(response.statusCode).toBe(500);
      expect(response.json().error.code).toBe('INVALID_TUNNEL_REVOCATION_PAGE');
      await app.close();
    }
  });

  it('fails closed when revocation stream output carries noncanonical timestamps', async () => {
    for (const occurredAt of [
      '2026-07-23T06:00:15Z',
      '2026-07-23T06:00:15.000+00:00',
    ]) {
      const deps = dependencies();
      deps.testState.setRevocationPage({
        items: [{
          sequence: 8,
          session_id: '55555555-5555-4555-8555-555555555555',
          gateway_id: 'gateway-rack-a-01',
          tunnel_ip: '10.90.10.21',
          reason: 'device_revoked',
          occurred_at: occurredAt,
        }],
        next_sequence: 8,
      });
      const app = await buildApp(deps);
      const response = await app.inject({
        method: 'GET',
        url: '/api/v1/tunnel/revocations?after_sequence=7&page_size=10',
        headers: gatewayHeaders,
      });
      expect(response.statusCode).toBe(500);
      expect(response.json().error.code).toBe('INVALID_TUNNEL_REVOCATION_PAGE');
      await app.close();
    }
  });

  it('fails closed when revocation stream output carries noncanonical identity or IP fields', async () => {
    for (const eventPatch of [
      {
        session_id: '55555555-5555-4555-8555-AAAAAAAAAAAA',
      },
      {
        tunnel_ip: '10.090.10.21',
      },
    ]) {
      const deps = dependencies();
      deps.testState.setRevocationPage({
        items: [{
          sequence: 8,
          session_id: '55555555-5555-4555-8555-555555555555',
          gateway_id: 'gateway-rack-a-01',
          tunnel_ip: '10.90.10.21',
          reason: 'device_revoked',
          occurred_at: now.toISOString(),
          ...eventPatch,
        }],
        next_sequence: 8,
      });
      const app = await buildApp(deps);
      const response = await app.inject({
        method: 'GET',
        url: '/api/v1/tunnel/revocations?after_sequence=7&page_size=10',
        headers: gatewayHeaders,
      });
      expect(response.statusCode).toBe(500);
      expect(response.json().error.code).toBe('INVALID_TUNNEL_REVOCATION_PAGE');
      await app.close();
    }
  });

  it('binds a gateway bearer token to exactly one mTLS certificate', async () => {
    const app = await buildApp(dependencies('dd'.repeat(32)));
    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('GATEWAY_MTLS_BINDING_MISMATCH');
    await app.close();
  });

  it('returns only independently addressed gateways with a fresh confirmed firewall lease', async () => {
    const app = await buildApp(dependencies());
    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      device_id: deviceId,
      items: [{
        gateway_id: 'gateway-rack-a-01',
        protocol: 'ikev2',
        host: '192.0.2.10',
        port: 500,
        nat_traversal_port: 4500,
        security_profiles: [
          'ikev2-classical-p384-aes256gcm-sha384-v1',
          'ikev2-hybrid-mlkem768-aes256gcm-sha384-v1',
        ],
        policy_generation: 42,
        policy_epoch: 1,
      }],
    });
    await app.close();
  });

  it('denies endpoint discovery and assertion issuance without a recent posture report', async () => {
    const deps = dependencies(thumbprint, { postureReport: null });
    const app = await buildApp(deps);
    const endpoints = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });
    const assertion = await issue(app);

    expect(endpoints.statusCode).toBe(403);
    expect(endpoints.json().error.code).toBe('DEVICE_POSTURE_REPORT_REQUIRED');
    expect(assertion.statusCode).toBe(403);
    expect(assertion.json().error.code).toBe('DEVICE_POSTURE_REPORT_REQUIRED');
    await app.close();
  });

  it('denies assertion issuance at the configured posture age boundary', async () => {
    const staleAt = new Date(Date.now() - 900_000).toISOString();
    const app = await buildApp(dependencies(thumbprint, {
      postureReport: postureReport(staleAt),
    }));
    const response = await issue(app);

    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('DEVICE_POSTURE_REPORT_STALE');
    await app.close();
  });

  it('does not disclose gateway endpoints to a quarantined enrolled device', async () => {
    const deps = dependencies();
    deps.testState.setDevice({ ...device, status: 'quarantined' });
    const app = await buildApp(deps);
    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('DEVICE_SECURITY_STATE_INVALID');
    await app.close();
  });

  it('fails closed on malformed stored credential or device certificate validity windows', async () => {
    const malformedCredential = dependencies();
    malformedCredential.testState.setCredential({ ...credential, not_after: 'not-a-timestamp' });
    const credentialApp = await buildApp(malformedCredential);
    const credentialResponse = await credentialApp.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });
    expect(credentialResponse.statusCode).toBe(403);
    expect(credentialResponse.json().error.code).toBe('DEVICE_NOT_ENROLLED');
    await credentialApp.close();

    const malformedDevice = dependencies();
    malformedDevice.testState.setDevice({ ...device, certificate_not_before: 'not-a-timestamp' });
    const deviceApp = await buildApp(malformedDevice);
    const deviceResponse = await deviceApp.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });
    expect(deviceResponse.statusCode).toBe(403);
    expect(deviceResponse.json().error.code).toBe('DEVICE_SECURITY_STATE_INVALID');
    await deviceApp.close();
  });

  it('denies endpoint discovery and assertion issue when the gateway readiness lease is stale', async () => {
    const deps = dependencies();
    deps.testState.setGatewayRuntimeState({
      ...deps.testState.gatewayRuntimeState(),
      lease_expires_at: new Date(Date.now() - 1_000).toISOString(),
    });
    const app = await buildApp(deps);
    const endpoints = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });
    expect(endpoints.statusCode).toBe(503);
    expect(endpoints.json().error.code).toBe('NO_HEALTHY_GATEWAY');
    const assertion = await issue(app);
    expect(assertion.statusCode).toBe(503);
    expect(assertion.json().error.code).toBe('GATEWAY_NOT_ACCEPTING');
    await app.close();
  });

  it('denies endpoint discovery and assertion issue when runtime readiness lacks a current service-token binding', async () => {
    const cases: Array<{
      name: string;
      serviceTokenId: GatewayRuntimeState['service_token_id'];
    }> = [
      { name: 'missing service token', serviceTokenId: null },
      { name: 'noncanonical service token', serviceTokenId: 'not-a-service-token-id' },
    ];
    for (const item of cases) {
      const deps = dependencies();
      deps.testState.setGatewayRuntimeState({
        ...deps.testState.gatewayRuntimeState(),
        service_token_id: item.serviceTokenId,
      });
      const app = await buildApp(deps);
      const endpoints = await app.inject({
        method: 'GET',
        url: '/api/v1/tunnel/endpoints',
        headers: {
          cookie: 'st_session=test-session-value',
          ...verifiedCertificateHeaders,
        },
      });
      expect(endpoints.statusCode, item.name).toBe(503);
      expect(endpoints.json().error.code, item.name).toBe('NO_HEALTHY_GATEWAY');
      const assertion = await issue(app);
      expect(assertion.statusCode, item.name).toBe(503);
      expect(assertion.json().error.code, item.name).toBe('GATEWAY_NOT_ACCEPTING');
      await app.close();
    }
  });

  it('fails closed when stored gateway heartbeat timestamps are missing, malformed, or from the future', async () => {
    const cases: Array<{
      name: string;
      patch: Partial<GatewayRuntimeState>;
    }> = [
      {
        name: 'missing last heartbeat',
        patch: { last_heartbeat_at: null },
      },
      {
        name: 'malformed last heartbeat',
        patch: { last_heartbeat_at: 'not-a-timestamp' },
      },
      {
        name: 'future last heartbeat',
        patch: { last_heartbeat_at: new Date(Date.now() + 60_000).toISOString() },
      },
      {
        name: 'lease before last heartbeat',
        patch: {
          last_heartbeat_at: new Date(Date.now()).toISOString(),
          lease_expires_at: new Date(Date.now() - 60_000).toISOString(),
        },
      },
    ];
    for (const item of cases) {
      const deps = dependencies();
      deps.testState.setGatewayRuntimeState({
        ...deps.testState.gatewayRuntimeState(),
        ...item.patch,
      });
      const app = await buildApp(deps);
      const endpoints = await app.inject({
        method: 'GET',
        url: '/api/v1/tunnel/endpoints',
        headers: {
          cookie: 'st_session=test-session-value',
          ...verifiedCertificateHeaders,
        },
      });
      expect(endpoints.statusCode, item.name).toBe(503);
      expect(endpoints.json().error.code, item.name).toBe('NO_HEALTHY_GATEWAY');
      const assertion = await issue(app);
      expect(assertion.statusCode, item.name).toBe(503);
      expect(assertion.json().error.code, item.name).toBe('GATEWAY_NOT_ACCEPTING');
      await app.close();
    }
  });

  it('fails closed when stored gateway readiness numeric fields are malformed', async () => {
    const baseline = dependencies().testState.gatewayRuntimeState();
    const cases: Array<{
      name: string;
      patch: Partial<GatewayRuntimeState>;
    }> = [
      {
        name: 'negative active sessions',
        patch: { active_sessions: -1 },
      },
      {
        name: 'non-safe maximum sessions',
        patch: { maximum_sessions: Number.MAX_SAFE_INTEGER + 1 },
      },
      {
        name: 'fractional policy generation',
        patch: { policy_generation: 42.5, firewall_generation: 42.5 },
      },
      {
        name: 'non-safe policy epoch',
        patch: { policy_epoch: Number.MAX_SAFE_INTEGER + 1 },
      },
      {
        name: 'fractional firewall generation',
        patch: { firewall_generation: 42.5 },
      },
    ];

    for (const item of cases) {
      const deps = dependencies();
      deps.testState.setGatewayRuntimeState({
        ...baseline,
        ...item.patch,
      });
      const app = await buildApp(deps);
      const endpoints = await app.inject({
        method: 'GET',
        url: '/api/v1/tunnel/endpoints',
        headers: {
          cookie: 'st_session=test-session-value',
          ...verifiedCertificateHeaders,
        },
      });
      expect(endpoints.statusCode, item.name).toBe(503);
      expect(endpoints.json().error.code, item.name).toBe('NO_HEALTHY_GATEWAY');
      const assertion = await issue(app);
      expect(assertion.statusCode, item.name).toBe(503);
      expect(assertion.json().error.code, item.name).toBe('GATEWAY_NOT_ACCEPTING');
      await app.close();
    }
  });

  it('fails closed when the runtime store returns readiness for another gateway', async () => {
    const deps = dependencies();
    deps.testState.setGatewayRuntimeLookupOverride({
      ...deps.testState.gatewayRuntimeState(),
      gateway_id: 'gateway-rack-b-02',
    });
    const app = await buildApp(deps);

    const assertion = await issue(app);

    expect(assertion.statusCode).toBe(503);
    expect(assertion.json().error.code).toBe('GATEWAY_NOT_ACCEPTING');
    await app.close();
  });

  it('does not publish endpoints when the runtime store returns duplicate rows for a gateway', async () => {
    const deps = dependencies();
    const runtime = deps.testState.gatewayRuntimeState();
    deps.testState.setGatewayRuntimeListOverride([
      runtime,
      {
        ...runtime,
        active_sessions: 12,
        heartbeat_sequence: runtime.heartbeat_sequence + 1,
      },
    ]);
    const app = await buildApp(deps);

    const endpoints = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });

    expect(endpoints.statusCode).toBe(503);
    expect(endpoints.json().error.code).toBe('NO_HEALTHY_GATEWAY');
    await app.close();
  });

  it('issues assertions for the exact gateway-applied firewall generation, not unrelated artifact generations', async () => {
    const app = await buildApp(dependencies(thumbprint, { latestArtifactGeneration: 43 }));
    const assertion = await issue(app);
    expect(assertion.statusCode).toBe(200);
    expect(assertion.json()).toMatchObject({
      gateway_id: 'gateway-rack-a-01',
      policy_generation: 42,
    });
    await app.close();
  });

  it('accepts authenticated gateway readiness only for the exact applied generation', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const unsafe = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: {
        reported_state: 'ready',
        accepting_new_sessions: true,
        active_sessions: 20,
        maximum_sessions: 300,
        policy_generation: 43,
        policy_epoch: 1,
        firewall_generation: 42,
      },
    });
    expect(unsafe.statusCode).toBe(422);
    expect(unsafe.json().error.code).toBe('UNSAFE_GATEWAY_READINESS');

    const missingEpoch = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: {
        reported_state: 'ready',
        accepting_new_sessions: true,
        active_sessions: 20,
        maximum_sessions: 300,
        policy_generation: 43,
        policy_epoch: 0,
        firewall_generation: 43,
      },
    });
    expect(missingEpoch.statusCode).toBe(422);
    expect(missingEpoch.json().error.code).toBe('UNSAFE_GATEWAY_READINESS');

    const misleadingReadyWithoutAcceptance = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: {
        reported_state: 'ready',
        accepting_new_sessions: false,
        active_sessions: 20,
        maximum_sessions: 300,
        policy_generation: 0,
        policy_epoch: 0,
        firewall_generation: 0,
      },
    });
    expect(misleadingReadyWithoutAcceptance.statusCode).toBe(422);
    expect(misleadingReadyWithoutAcceptance.json().error.code).toBe(
      'UNSAFE_GATEWAY_READINESS',
    );

    const misleadingReadyWithMismatchedFirewall = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: {
        reported_state: 'ready',
        accepting_new_sessions: false,
        active_sessions: 20,
        maximum_sessions: 300,
        policy_generation: 43,
        policy_epoch: 2,
        firewall_generation: 42,
      },
    });
    expect(misleadingReadyWithMismatchedFirewall.statusCode).toBe(422);
    expect(misleadingReadyWithMismatchedFirewall.json().error.code).toBe(
      'UNSAFE_GATEWAY_READINESS',
    );

    const safe = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: {
        reported_state: 'ready',
        accepting_new_sessions: true,
        active_sessions: 20,
        maximum_sessions: 300,
        policy_generation: 43,
        policy_epoch: 2,
        firewall_generation: 43,
      },
    });
    expect(safe.statusCode).toBe(200);
    expect(safe.json()).toMatchObject({
      gateway_id: 'gateway-rack-a-01',
      desired_state: 'active',
      effective_accepting_new_sessions: true,
      heartbeat_sequence: 2,
    });

    const stale = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: {
        reported_state: 'ready',
        accepting_new_sessions: true,
        active_sessions: 20,
        maximum_sessions: 300,
        policy_generation: 42,
        policy_epoch: 1,
        firewall_generation: 42,
      },
    });
    expect(stale.statusCode).toBe(200);
    expect(stale.json()).toMatchObject({
      gateway_id: 'gateway-rack-a-01',
      desired_state: 'active',
      effective_accepting_new_sessions: false,
      heartbeat_sequence: 3,
    });
    expect(deps.testState.gatewayRuntimeState()).toMatchObject({
      reported_state: 'degraded',
      reported_accepting_new_sessions: false,
      policy_generation: 43,
      policy_epoch: 2,
      firewall_generation: 43,
    });

    const recovered = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: {
        reported_state: 'ready',
        accepting_new_sessions: true,
        active_sessions: 20,
        maximum_sessions: 300,
        policy_generation: 44,
        policy_epoch: 3,
        firewall_generation: 44,
      },
    });
    expect(recovered.statusCode).toBe(200);
    expect(recovered.json()).toMatchObject({
      gateway_id: 'gateway-rack-a-01',
      desired_state: 'active',
      effective_accepting_new_sessions: true,
      heartbeat_sequence: 4,
    });

    deps.testState.rejectGatewayHeartbeatCredential();
    const revokedDuringRequest = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: {
        reported_state: 'ready',
        accepting_new_sessions: true,
        active_sessions: 20,
        maximum_sessions: 300,
        policy_generation: 44,
        policy_epoch: 3,
        firewall_generation: 44,
      },
    });
    expect(revokedDuringRequest.statusCode).toBe(403);
    expect(revokedDuringRequest.json().error.code).toBe(
      'GATEWAY_CREDENTIAL_INACTIVE',
    );
    await app.close();
  });

  it('lets a named administrator drain a gateway and immediately blocks new assertions', async () => {
    const deps = dependencies(thumbprint, { administrator: true });
    const app = await buildApp(deps);
    const listed = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateways',
      headers: {
        cookie: 'st_session=test-session-value',
      },
    });
    expect(listed.statusCode).toBe(200);
    expect(listed.json()).toMatchObject({
      items: [{
        gateway_id: 'gateway-rack-a-01',
        endpoint: {
          protocol: 'ikev2',
          host: '192.0.2.10',
          port: 500,
          nat_traversal_port: 4500,
          security_profiles: [
            'ikev2-classical-p384-aes256gcm-sha384-v1',
            'ikev2-hybrid-mlkem768-aes256gcm-sha384-v1',
          ],
        },
        effective_accepting_new_sessions: true,
      }],
    });
    const response = await app.inject({
      method: 'PATCH',
      url: '/api/v1/tunnel/gateways/gateway-rack-a-01',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
      },
      payload: {
        desired_state: 'draining',
        expected_control_version: 1,
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      gateway_id: 'gateway-rack-a-01',
      desired_state: 'draining',
      control_version: 2,
      effective_accepting_new_sessions: false,
    });
    const conflict = await app.inject({
      method: 'PATCH',
      url: '/api/v1/tunnel/gateways/gateway-rack-a-01',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
      },
      payload: {
        desired_state: 'active',
        expected_control_version: 1,
      },
    });
    expect(conflict.statusCode).toBe(409);
    expect(conflict.json().error.code).toBe('VERSION_CONFLICT');
    expect(deps.testState.auditEvents().at(-1)).toMatchObject({
      action: 'tunnel.gateway.desired_state.set',
      result: 'failure',
    });
    const assertion = await issue(app);
    expect(assertion.statusCode).toBe(503);
    expect(assertion.json().error.code).toBe('GATEWAY_NOT_ACCEPTING');
    await app.close();
  });

  it('rejects gateway lifecycle mutation without current administrator MFA evidence', async () => {
    const administratorHeaders = {
      cookie: 'st_session=test-session-value',
      origin: 'http://localhost:3000',
      'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
    };
    for (const item of [
      {
        name: 'missing MFA method',
        sessionPatch: { authentication_methods: ['pwd'] },
        expectedCode: 'MFA_SESSION_REQUIRED',
      },
      {
        name: 'stale MFA timestamp',
        sessionPatch: {
          authentication_methods: ['pwd', 'totp'],
          mfa_authenticated_at: new Date(Date.now() - (9 * 60 * 60 * 1000)).toISOString(),
        },
        expectedCode: 'MFA_FRESHNESS_REQUIRED',
      },
    ] satisfies Array<{
      name: string;
      sessionPatch: Partial<SessionPrincipalRecord['session']>;
      expectedCode: string;
    }>) {
      const deps = dependencies(thumbprint, {
        administrator: true,
        sessionPatch: item.sessionPatch,
      });
      const app = await buildApp(deps);
      const response = await app.inject({
        method: 'PATCH',
        url: '/api/v1/tunnel/gateways/gateway-rack-a-01',
        headers: administratorHeaders,
        payload: {
          desired_state: 'draining',
          expected_control_version: 1,
        },
      });
      expect(response.statusCode, item.name).toBe(403);
      expect(response.json().error.code, item.name).toBe(item.expectedCode);
      expect(deps.testState.auditEvents(), item.name).toHaveLength(0);
      await app.close();
    }
  });

  it('rejects device tunnel credential mutation without current administrator MFA evidence', async () => {
    const administratorHeaders = {
      cookie: 'st_session=test-session-value',
      origin: 'http://localhost:3000',
      'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
    };
    const payload = {
      certificate_thumbprint_sha256: 'ab'.repeat(32),
      public_key_spki_sha256: null,
      status: 'active',
      not_before: new Date(now.getTime() - 60_000).toISOString(),
      not_after: new Date(now.getTime() + 86_400_000).toISOString(),
      revoked_at: null,
      expected_version: 1,
    };
    for (const item of [
      {
        name: 'missing MFA method',
        sessionPatch: { authentication_methods: ['pwd'] },
        expectedCode: 'MFA_SESSION_REQUIRED',
      },
      {
        name: 'stale MFA timestamp',
        sessionPatch: {
          authentication_methods: ['pwd', 'totp'],
          mfa_authenticated_at: new Date(Date.now() - (9 * 60 * 60 * 1000)).toISOString(),
        },
        expectedCode: 'MFA_FRESHNESS_REQUIRED',
      },
    ] satisfies Array<{
      name: string;
      sessionPatch: Partial<SessionPrincipalRecord['session']>;
      expectedCode: string;
    }>) {
      const deps = dependencies(thumbprint, {
        administrator: true,
        sessionPatch: item.sessionPatch,
      });
      const app = await buildApp(deps);
      const response = await app.inject({
        method: 'PUT',
        url: `/api/v1/devices/${deviceId}/tunnel-credential`,
        headers: administratorHeaders,
        payload,
      });
      expect(response.statusCode, item.name).toBe(403);
      expect(response.json().error.code, item.name).toBe(item.expectedCode);
      expect(deps.testState.auditEvents(), item.name).toHaveLength(0);
      await app.close();
    }
  });

  it('requires the certificate lifecycle API instead of overwriting an enrolled credential', async () => {
    const deps = dependencies(thumbprint, { administrator: true });
    const app = await buildApp(deps);
    const response = await app.inject({
      method: 'PUT',
      url: `/api/v1/devices/${deviceId}/tunnel-credential`,
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
      },
      payload: {
        certificate_thumbprint_sha256: 'AB'.repeat(32),
        public_key_spki_sha256: 'CD'.repeat(32),
        status: 'active',
        not_before: new Date(now.getTime() - 60_000).toISOString(),
        not_after: new Date(now.getTime() + 86_400_000).toISOString(),
        revoked_at: null,
        expected_version: 1,
      },
    });
    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_LIFECYCLE_REQUIRED');
    expect(deps.testState.auditEvents()).toHaveLength(0);
    await app.close();
  });

  it('records immutable generation history during initial credential commissioning', async () => {
    const deps = dependencies(thumbprint, { administrator: true });
    deps.testState.setCredential(null);
    const app = await buildApp(deps);
    const response = await app.inject({
      method: 'PUT',
      url: `/api/v1/devices/${deviceId}/tunnel-credential`,
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
      },
      payload: {
        certificate_thumbprint_sha256: 'AB'.repeat(32),
        public_key_spki_sha256: 'CD'.repeat(32),
        status: 'active',
        not_before: new Date(now.getTime() - 60_000).toISOString(),
        not_after: new Date(now.getTime() + 86_400_000).toISOString(),
        revoked_at: null,
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      device_id: deviceId,
      certificate_thumbprint_sha256: 'ab'.repeat(32),
      public_key_spki_sha256: 'cd'.repeat(32),
      status: 'active',
      version: 1,
    });
    expect(deps.testState.certificateGeneration()).toMatchObject({
      certificate_serial: device.certificate_serial,
      certificate_thumbprint_sha256: 'ab'.repeat(32),
      status: 'active',
    });
    expect(deps.testState.auditEvents().at(-1)).toMatchObject({
      action: 'device.tunnel_credential.upsert',
      result: 'success',
    });
    await app.close();
  });

  it('rejects admin tunnel session termination without current administrator MFA evidence', async () => {
    const administratorHeaders = {
      cookie: 'st_session=test-session-value',
      origin: 'http://localhost:3000',
      'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
    };
    for (const item of [
      {
        name: 'missing MFA method',
        sessionPatch: { authentication_methods: ['pwd'] },
        expectedCode: 'MFA_SESSION_REQUIRED',
      },
      {
        name: 'stale MFA timestamp',
        sessionPatch: {
          authentication_methods: ['pwd', 'totp'],
          mfa_authenticated_at: new Date(Date.now() - (9 * 60 * 60 * 1000)).toISOString(),
        },
        expectedCode: 'MFA_FRESHNESS_REQUIRED',
      },
    ] satisfies Array<{
      name: string;
      sessionPatch: Partial<SessionPrincipalRecord['session']>;
      expectedCode: string;
    }>) {
      const deps = dependencies(thumbprint, {
        administrator: true,
        sessionPatch: item.sessionPatch,
      });
      const app = await buildApp(deps);
      const response = await app.inject({
        method: 'POST',
        url: '/api/v1/tunnel/sessions/55555555-5555-4555-8555-555555555555/terminate',
        headers: administratorHeaders,
        payload: { reason: 'operator_test' },
      });
      expect(response.statusCode, item.name).toBe(403);
      expect(response.json().error.code, item.name).toBe(item.expectedCode);
      expect(deps.testState.tunnelSessionTerminationAttempts(), item.name).toBe(0);
      expect(deps.testState.auditEvents(), item.name).toHaveLength(0);
      await app.close();
    }
  });

  it('audits admin tunnel session termination after current administrator MFA evidence', async () => {
    const deps = dependencies(thumbprint, { administrator: true });
    const app = await buildApp(deps);
    const clientNonce = randomBytes(32).toString('base64url');
    const issueResponse = await app.inject({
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
    expect(issueResponse.statusCode).toBe(200);
    const issued = issueResponse.json();
    const redeemResponse = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: issued.assertion,
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        tunnel_ip: tunnelIp,
      },
    });
    expect(redeemResponse.statusCode).toBe(200);

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/sessions/55555555-5555-4555-8555-555555555555/terminate',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
      },
      payload: { reason: 'operator_test' },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      session_id: '55555555-5555-4555-8555-555555555555',
      status: 'terminated',
      version: 2,
    });
    expect(deps.testState.tunnelSessionTerminationAttempts()).toBe(1);
    expect(deps.testState.auditEvents().at(-1)).toMatchObject({
      action: 'tunnel.session.terminate_by_admin',
      result: 'success',
    });
    await app.close();
  });

  it('requires a fresh authenticated heartbeat after gateway reactivation', async () => {
    const deps = dependencies(thumbprint, { administrator: true });
    const app = await buildApp(deps);
    const administratorHeaders = {
      cookie: 'st_session=test-session-value',
      origin: 'http://localhost:3000',
      'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
    };
    const heartbeatPayload = {
      reported_state: 'ready',
      accepting_new_sessions: true,
      active_sessions: 0,
      maximum_sessions: 300,
      policy_generation: 43,
      policy_epoch: 2,
      firewall_generation: 43,
    };

    const drained = await app.inject({
      method: 'PATCH',
      url: '/api/v1/tunnel/gateways/gateway-rack-a-01',
      headers: administratorHeaders,
      payload: {
        desired_state: 'draining',
        expected_control_version: 1,
      },
    });
    expect(drained.statusCode).toBe(200);
    const heartbeatWhileDraining = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: heartbeatPayload,
    });
    expect(heartbeatWhileDraining.statusCode).toBe(200);
    expect(heartbeatWhileDraining.json()).toMatchObject({
      desired_state: 'draining',
      effective_accepting_new_sessions: false,
    });
    expect(deps.testState.gatewayRuntimeState()).toMatchObject({
      desired_state: 'draining',
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
    });

    const reactivated = await app.inject({
      method: 'PATCH',
      url: '/api/v1/tunnel/gateways/gateway-rack-a-01',
      headers: administratorHeaders,
      payload: {
        desired_state: 'active',
        expected_control_version: 2,
      },
    });
    expect(reactivated.statusCode).toBe(200);
    expect(reactivated.json()).toMatchObject({
      desired_state: 'active',
      reported_state: 'unknown',
      reported_accepting_new_sessions: false,
      lease_expires_at: null,
      effective_accepting_new_sessions: false,
    });
    const beforeFreshHeartbeat = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });
    expect(beforeFreshHeartbeat.statusCode).toBe(503);
    expect(beforeFreshHeartbeat.json().error.code).toBe('NO_HEALTHY_GATEWAY');

    const freshHeartbeat = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: heartbeatPayload,
    });
    expect(freshHeartbeat.statusCode).toBe(200);
    const afterFreshHeartbeat = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });
    expect(afterFreshHeartbeat.statusCode).toBe(200);
    await app.close();
  });

  it('disabling a gateway terminates its active sessions in the same audited mutation', async () => {
    const app = await buildApp(dependencies(thumbprint, { administrator: true }));
    const response = await app.inject({
      method: 'PATCH',
      url: '/api/v1/tunnel/gateways/gateway-rack-a-01',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
      },
      payload: {
        desired_state: 'disabled',
        expected_control_version: 1,
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      desired_state: 'disabled',
      effective_accepting_new_sessions: false,
      terminated_sessions: 2,
    });
    await app.close();
  });

  it('issues an MFA/device-bound assertion without exposing the clear nonce in its claims', async () => {
    const app = await buildApp(dependencies());
    const issueResponse = await issue(app);
    expect(issueResponse.statusCode).toBe(200);
    const issued = issueResponse.json();
    expect(issued).toMatchObject({
      gateway_id: 'gateway-rack-a-01',
      device_id: deviceId,
      policy_generation: 42,
      protected_networks: ['10.80.0.0/24'],
      protected_dns_servers: ['10.80.0.53'],
    });

    const decodedPayload = JSON.parse(Buffer.from(issued.assertion.split('.')[1], 'base64url').toString('utf8'));
    expect(decodedPayload.client_nonce_sha256).toMatch(/^[A-Za-z0-9_-]{43}$/u);
    expect(decodedPayload.protected_networks).toEqual(['10.80.0.0/24']);
    expect(decodedPayload.protected_dns_servers).toEqual(['10.80.0.53']);
    expect(decodedPayload.client_nonce).toBeUndefined();
    await app.close();
  });

  it('issues and redeems SignedEnvelopeV2 tunnel assertions in GA mode', async () => {
    const app = await buildApp(dependencies(thumbprint, {
      tunnelAssertionSigning: v2TunnelAssertionSigning(),
    }));
    const clientNonce = randomBytes(32).toString('base64url');
    const issueResponse = await app.inject({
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
    expect(issueResponse.statusCode).toBe(200);
    const issued = issueResponse.json();
    expect(issued.assertion).toMatch(/^stv2\.[A-Za-z0-9_-]+$/u);
    const envelope = JSON.parse(Buffer.from(issued.assertion.slice('stv2.'.length), 'base64url').toString('utf8')) as {
      context: string;
      generation: number;
      signatures: Array<{ algorithm: string; keyId: string }>;
      payload: Record<string, unknown>;
    };
    expect(envelope.context).toBe('tunnel_assertion');
    expect(envelope.generation).toBe(42);
    expect(envelope.signatures.map((signature) => signature.algorithm).sort()).toEqual(['Ed25519', 'ML-DSA-65']);
    expect(envelope.signatures).toContainEqual(expect.objectContaining({
      algorithm: 'ML-DSA-65',
      keyId: 'tunnel-assertion-ml-dsa-current',
    }));
    expect(envelope.payload.clientNonceSha256).toMatch(/^[A-Za-z0-9_-]{43}$/u);
    expect(envelope.payload.protectedNetworks).toEqual(['10.80.0.0/24']);
    expect(envelope.payload.protectedDnsServers).toEqual(['10.80.0.53']);
    expect(envelope.payload.client_nonce).toBeUndefined();

    const redeemResponse = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: issued.assertion,
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        tunnel_ip: tunnelIp,
      },
    });
    expect(redeemResponse.statusCode).toBe(200);
    expect(redeemResponse.json()).toMatchObject({
      device_id: deviceId,
      gateway_id: 'gateway-rack-a-01',
      tunnel_ip: tunnelIp,
      policy_generation: 42,
      status: 'active',
    });
    await app.close();
  });

  it('rejects legacy tunnel assertions in GA acceptance mode', async () => {
    const app = await buildApp(dependencies(thumbprint, {
      tunnelAssertionSigning: v2TunnelAssertionSigning(),
    }));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: 'a'.repeat(128),
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: randomBytes(32).toString('base64url'),
        tunnel_ip: tunnelIp,
      },
    });
    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('INVALID_TUNNEL_ASSERTION');
    expect(response.json().error.message).toMatch(/SignedEnvelopeV2 tunnel assertions/u);
    await app.close();
  });

  it('accepts the dedicated broker origin only for assertion issuance', async () => {
    const app = await buildApp(dependencies());
    const issueResponse = await issue(app, true, 'https://broker.example.test');
    expect(issueResponse.statusCode).toBe(200);

    const adminMutation = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/sessions/55555555-5555-4555-8555-555555555555/terminate',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'https://broker.example.test',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
      },
      payload: { reason: 'test' },
    });
    expect(adminMutation.statusCode).toBe(403);
    expect(adminMutation.json().error.code).toBe('INVALID_ORIGIN');
    await app.close();
  });

  it('rejects a second redemption of the same assertion', async () => {
    const app = await buildApp(dependencies());
    const clientNonce = randomBytes(32).toString('base64url');
    const issueResponse = await app.inject({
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
    expect(issueResponse.statusCode).toBe(200);
    const issued = issueResponse.json();
    const payload = {
      assertion: issued.assertion,
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
      tunnel_instance_id: tunnelInstanceId,
      client_nonce: clientNonce,
      tunnel_ip: tunnelIp,
    };
    const first = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload,
    });
    const second = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload,
    });
    expect(first.statusCode).toBe(200);
    expect(first.json()).toMatchObject({
      session_id: '55555555-5555-4555-8555-555555555555',
      identity_id: identityId,
      device_id: deviceId,
      application_id: protectedApplication.id,
      gateway_id: 'gateway-rack-a-01',
      tunnel_ip: tunnelIp,
      status: 'active',
      authentication_methods: ['pwd', 'totp'],
      policy_generation: 42,
    });
    expect(second.statusCode).toBe(401);
    expect(second.json().error.code).toBe('TUNNEL_ASSERTION_REJECTED');
    await app.close();
  });

  it('rechecks posture freshness when a gateway redeems an issued assertion', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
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
    expect(issued.statusCode).toBe(200);
    deps.testState.setPostureReport(postureReport(
      new Date(Date.now() - 901_000).toISOString(),
    ));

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
    expect(redeemed.statusCode).toBe(403);
    expect(redeemed.json().error.code).toBe('DEVICE_POSTURE_REPORT_STALE');
    await app.close();
  });

  it('terminates and audits an active session whose posture becomes stale at heartbeat', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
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
    expect(redeemed.statusCode).toBe(200);
    deps.testState.setPostureReport(postureReport(
      new Date(Date.now() - 901_000).toISOString(),
    ));

    const heartbeat = await app.inject({
      method: 'POST',
      url: `/api/v1/tunnel/sessions/${redeemed.json().session_id}/heartbeat`,
      headers: gatewayHeaders,
    });
    expect(heartbeat.statusCode).toBe(403);
    expect(heartbeat.json().error.code).toBe('DEVICE_POSTURE_REPORT_STALE');
    expect(deps.testState.tunnelSessionTerminationAttempts()).toBe(1);
    expect(deps.testState.auditEvents()).toContainEqual(expect.objectContaining({
      action: 'tunnel.session.posture_revalidate',
      result: 'success',
    }));
    await app.close();
  });

  it('fails closed when stored tunnel session response fields are malformed before broker emission', async () => {
    for (const patch of [
      { id: '55555555-5555-4555-8555-AAAAAAAAAAAA' },
      { assertion_id: 'not-a-uuid' },
      { application_id: 'not-a-uuid' },
      { authentication_methods: ['pwd'] },
      { authentication_methods: ['pwd', 'totp', 'totp'] },
      { mfa_authenticated_at: '2026-07-23T05:00:00Z' },
      { mfa_authenticated_at: new Date(now.getTime() + 1_000).toISOString() },
      { policy_generation: 0 },
      { source_zone: 'managed clients' },
      { tunnel_ip: '10.090.10.21' },
      { version: 0 },
    ] satisfies Partial<TunnelSession>[]) {
      const deps = dependencies();
      deps.testState.setSessionResponsePatch(patch);
      const app = await buildApp(deps);
      const clientNonce = randomBytes(32).toString('base64url');
      const issueResponse = await app.inject({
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
      expect(issueResponse.statusCode).toBe(200);
      const redeemed = await app.inject({
        method: 'POST',
        url: '/api/v1/tunnel/assertions/redeem',
        headers: gatewayHeaders,
        payload: {
          assertion: issueResponse.json().assertion,
          gateway_id: 'gateway-rack-a-01',
          device_id: deviceId,
          application_id: protectedApplication.id,
          certificate_thumbprint_sha256: thumbprint,
          tunnel_instance_id: tunnelInstanceId,
          client_nonce: clientNonce,
          tunnel_ip: tunnelIp,
        },
      });
      expect(redeemed.statusCode, JSON.stringify(patch)).toBe(500);
      expect(redeemed.json().error.code).toBe('INVALID_TUNNEL_SESSION_RESPONSE');
      await app.close();
    }
  }, malformedSessionResponseTestTimeoutMs);

  it('rejects redemption when the gateway runtime generation no longer matches the assertion generation', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const clientNonce = randomBytes(32).toString('base64url');
    const issueResponse = await app.inject({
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
    expect(issueResponse.statusCode).toBe(200);
    deps.testState.setGatewayRuntimeState({
      ...deps.testState.gatewayRuntimeState(),
      policy_generation: 43,
      policy_epoch: 2,
      firewall_generation: 43,
    });
    const redeemed = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: issueResponse.json().assertion,
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        tunnel_ip: tunnelIp,
      },
    });
    expect(redeemed.statusCode).toBe(401);
    expect(redeemed.json().error.code).toBe('TUNNEL_ASSERTION_REJECTED');
    await app.close();
  });

  it('materializes a newer signed gateway policy generation after assertion redemption', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const initialPolicy = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(initialPolicy.statusCode).toBe(200);
    expect(initialPolicy.headers.etag).toBe('"st-gateway-policy-1"');
    const initialPayload = JSON.parse(Buffer.from(initialPolicy.json().payload, 'base64url').toString('utf8'));
    expect(initialPayload.tuples).toEqual([]);

    const clientNonce = randomBytes(32).toString('base64url');
    const issueResponse = await app.inject({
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
    expect(issueResponse.statusCode).toBe(200);
    const issued = issueResponse.json();
    const redeemed = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: issued.assertion,
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        tunnel_ip: tunnelIp,
      },
    });
    expect(redeemed.statusCode).toBe(200);

    const updatedPolicy = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: {
        ...gatewayHeaders,
        'if-none-match': initialPolicy.headers.etag!,
      },
    });
    expect(updatedPolicy.statusCode).toBe(200);
    expect(updatedPolicy.headers.etag).toBe('"st-gateway-policy-2"');
    expect(updatedPolicy.headers['x-st-policy-generation']).toBe('2');
    const updatedPayload = JSON.parse(Buffer.from(updatedPolicy.json().payload, 'base64url').toString('utf8'));
    expect(updatedPayload.tuples).toEqual([
      {
        sourceIp: tunnelIp,
        destinationIp: protectedApplication.vip_address,
        protocol: protectedApplication.listener_protocol,
        destinationPort: protectedApplication.listener_port,
      },
      {
        sourceIp: tunnelIp,
        destinationIp: '10.80.0.53',
        protocol: 'tcp',
        destinationPort: 53,
      },
      {
        sourceIp: tunnelIp,
        destinationIp: '10.80.0.53',
        protocol: 'udp',
        destinationPort: 53,
      },
    ]);
    expect(verifyGatewayPolicyEnvelopeSignature(
      updatedPolicy.json(),
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);
    await app.close();
  });

  it('removes active-session tuples when the authoritative posture report is stale', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    await establishApplicationSession(app);
    deps.testState.setPostureReport(postureReport(
      new Date(Date.now() - 901_000).toISOString(),
    ));

    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(response.statusCode).toBe(200);
    const payload = JSON.parse(Buffer.from(response.json().payload, 'base64url').toString('utf8'));
    expect(payload.tuples).toEqual([]);
    expect(verifyGatewayPolicyEnvelopeSignature(
      response.json(),
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);
    await app.close();
  });

  it('advances signed gateway policy after redemption even when no application tuple is allowed', async () => {
    const deps = dependencies(thumbprint, { includeApplicationAccess: false });
    const app = await buildApp(deps);
    const initialPolicy = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(initialPolicy.statusCode).toBe(200);
    expect(initialPolicy.headers.etag).toBe('"st-gateway-policy-1"');
    const initialPayload = JSON.parse(Buffer.from(initialPolicy.json().payload, 'base64url').toString('utf8'));
    expect(initialPayload.policyEpoch).toBe(1);
    expect(initialPayload.tuples).toEqual([]);

    const clientNonce = randomBytes(32).toString('base64url');
    const issueResponse = await app.inject({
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
    expect(issueResponse.statusCode).toBe(200);
    const redeemed = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: issueResponse.json().assertion,
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        tunnel_ip: tunnelIp,
      },
    });
    expect(redeemed.statusCode).toBe(200);

    const updatedPolicy = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: {
        ...gatewayHeaders,
        'if-none-match': initialPolicy.headers.etag!,
      },
    });
    expect(updatedPolicy.statusCode).toBe(200);
    expect(updatedPolicy.headers.etag).toBe('"st-gateway-policy-2"');
    expect(updatedPolicy.headers['x-st-policy-generation']).toBe('2');
    const updatedPayload = JSON.parse(Buffer.from(updatedPolicy.json().payload, 'base64url').toString('utf8'));
    expect(updatedPayload.policyEpoch).toBe(2);
    expect(updatedPayload.tuples).toEqual([]);
    expect(updatedPolicy.json()).not.toEqual(initialPolicy.json());
    await app.close();
  });

  it('rejects a gateway credential used for another gateway before redemption', async () => {
    const app = await buildApp(dependencies());
    const clientNonce = randomBytes(32).toString('base64url');
    const issueResponse = await app.inject({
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
    const issued = issueResponse.json();
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: issued.assertion,
        gateway_id: 'gateway-rack-b-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        tunnel_ip: '10.90.11.21',
      },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('GATEWAY_BINDING_MISMATCH');
    await app.close();
  });

  it('rejects an address outside the gateway-exclusive pool', async () => {
    const app = await buildApp(dependencies());
    const clientNonce = randomBytes(32).toString('base64url');
    const issueResponse = await app.inject({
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
    const issued = issueResponse.json();
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: issued.assertion,
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        tunnel_ip: '10.91.10.21',
      },
    });
    expect(response.statusCode).toBe(422);
    expect(response.json().error.code).toBe('TUNNEL_IP_OUTSIDE_GATEWAY_POOL');
    await app.close();
  });

  it('publishes and reuses the exact independently signed default-deny gateway snapshot', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const first = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    const second = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(first.statusCode).toBe(200);
    expect(first.json()).toEqual(second.json());
    expect(first.json()).toEqual({
      algorithm: 'Ed25519',
      format: 'secure-transmission.gateway-policy.v1',
      keyId: 'firewall-test-key',
      payload: expect.any(String),
      signature: expect.any(String),
    });
    expect(verifyGatewayPolicyEnvelopeSignature(
      first.json(),
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);
    expect(first.headers['x-st-policy-generation']).toBe('1');
    expect(first.headers.etag).toBe('"st-gateway-policy-1"');
    const firstPayload = JSON.parse(Buffer.from(first.json().payload, 'base64url').toString('utf8'));
    expect(firstPayload.policyEpoch).toBe(1);
    expect(Date.parse(firstPayload.expiresAt) - Date.parse(firstPayload.issuedAt)).toBeLessThanOrEqual(60_000);
    expect(first.headers['x-st-policy-expires-at']).toBe(firstPayload.expiresAt);
    expect(deps.testState.gatewayPolicyMaterialReads()).toBe(2);
    const unchanged = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: {
        ...gatewayHeaders,
        'if-none-match': first.headers.etag!,
      },
    });
    expect(unchanged.statusCode).toBe(304);
    expect(unchanged.body).toBe('');
    expect(unchanged.headers.etag).toBe(first.headers.etag);
    expect(unchanged.headers['x-st-policy-generation']).toBe('1');
    expect(deps.testState.gatewayPolicyMaterialReads()).toBe(2);

    deps.testState.advanceGatewayPolicyEpoch();
    const changedEpoch = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: {
        ...gatewayHeaders,
        'if-none-match': first.headers.etag!,
      },
    });
    expect(changedEpoch.statusCode).toBe(200);
    expect(changedEpoch.headers.etag).toBe('"st-gateway-policy-2"');
    expect(changedEpoch.headers['x-st-policy-generation']).toBe('2');
    const changedEpochPayload = JSON.parse(Buffer.from(changedEpoch.json().payload, 'base64url').toString('utf8'));
    expect(changedEpochPayload.policyEpoch).toBe(2);
    expect(deps.testState.gatewayPolicyMaterialReads()).toBe(3);

    const staleCondition = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: {
        ...gatewayHeaders,
        'if-none-match': '"st-gateway-policy-999"',
      },
    });
    expect(staleCondition.statusCode).toBe(200);
    expect(staleCondition.headers.etag).toBe(changedEpoch.headers.etag);

    const malformedCondition = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: {
        ...gatewayHeaders,
        'if-none-match': 'W/"st-gateway-policy-1"',
      },
    });
    expect(malformedCondition.statusCode).toBe(400);
    expect(malformedCondition.json().error.code).toBe('INVALID_IF_NONE_MATCH');
    await app.close();
  });

  it('does not reuse a stored gateway snapshot whose signature no longer verifies', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const first = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(first.statusCode).toBe(200);
    expect(first.headers['x-st-policy-generation']).toBe('1');
    expect(verifyGatewayPolicyEnvelopeSignature(
      first.json(),
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);

    deps.testState.tamperReusableGatewayPolicyEnvelope();
    const second = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });

    expect(second.statusCode).toBe(200);
    expect(second.headers['x-st-policy-generation']).toBe('2');
    expect(second.json()).not.toEqual(first.json());
    expect(verifyGatewayPolicyEnvelopeSignature(
      second.json(),
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);
    expect(deps.testState.gatewayPolicyMaterialReads()).toBe(2);
    await app.close();
  });

  it('does not reuse a validly signed stored gateway snapshot whose payload does not match the row', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const first = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(first.statusCode).toBe(200);
    expect(first.headers['x-st-policy-generation']).toBe('1');
    expect(verifyGatewayPolicyEnvelopeSignature(
      first.json(),
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);

    deps.testState.replaceReusableGatewayPolicyEnvelopeWithSignedTupleMismatch();
    const second = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });

    expect(second.statusCode).toBe(200);
    expect(second.headers['x-st-policy-generation']).toBe('2');
    expect(second.json()).not.toEqual(first.json());
    expect(verifyGatewayPolicyEnvelopeSignature(
      second.json(),
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);
    expect(deps.testState.gatewayPolicyMaterialReads()).toBe(2);
    await app.close();
  });

  it('does not reuse a validly signed stored gateway snapshot with noncanonical tuple order', async () => {
    const deps = dependencies();
    const sessions: TunnelSession[] = ['10.90.10.22', '10.90.10.21'].map((ip, index) => ({
      id: `aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa${index}`,
      assertion_id: `bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb${index}`,
      identity_id: identityId,
      user_auth_epoch: 7,
      auth_session_id: sessionId,
      device_id: deviceId,
      application_id: protectedApplication.id,
      certificate_thumbprint_sha256: thumbprint,
      tunnel_instance_id: `cccccccc-cccc-4ccc-8ccc-ccccccccccc${index}`,
      tunnel_ip: ip,
      gateway_id: 'gateway-rack-a-01',
      gateway_service_token_id: serviceTokenId,
      authentication_methods: ['pwd', 'totp'],
      mfa_authenticated_at: now.toISOString(),
      policy_generation: 42,
      source_zone: 'managed_clients',
      status: 'active',
      started_at: now.toISOString(),
      authorization_expires_at: new Date(now.getTime() + 3_600_000).toISOString(),
      lease_expires_at: new Date(now.getTime() + 180_000).toISOString(),
      last_heartbeat_at: now.toISOString(),
      ended_at: null,
      termination_reason: null,
      version: 1,
      created_at: now.toISOString(),
      updated_at: now.toISOString(),
    }));
    deps.store.getGatewayPolicyMaterial = async () => ({
      sessions,
      identities: [identity],
      devices: [device],
      credentials: [credential],
      gateway_tokens: [],
      gateway_runtime_states: [currentGatewayPolicyRuntimeState()],
      applications: [protectedApplication],
      policies: [allowPolicy],
    });
    const app = await buildApp(deps);
    const first = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(first.statusCode).toBe(200);
    expect(first.headers['x-st-policy-generation']).toBe('1');
    const firstPayload = JSON.parse(Buffer.from(first.json().payload, 'base64url').toString('utf8'));
    expect(firstPayload.tuples.map((tuple: GatewayPolicyTuple) => tuple.sourceIp)).toEqual([
      '10.90.10.21',
      '10.90.10.21',
      '10.90.10.21',
      '10.90.10.22',
      '10.90.10.22',
      '10.90.10.22',
    ]);

    deps.testState.replaceReusableGatewayPolicyEnvelopeWithSignedTupleOrderMismatch();
    const second = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });

    expect(second.statusCode).toBe(200);
    expect(second.headers['x-st-policy-generation']).toBe('2');
    expect(second.json()).not.toEqual(first.json());
    expect(verifyGatewayPolicyEnvelopeSignature(
      second.json(),
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);
    const secondPayload = JSON.parse(Buffer.from(second.json().payload, 'base64url').toString('utf8'));
    expect(secondPayload.tuples.map((tuple: GatewayPolicyTuple) => tuple.sourceIp)).toEqual([
      '10.90.10.21',
      '10.90.10.21',
      '10.90.10.21',
      '10.90.10.22',
      '10.90.10.22',
      '10.90.10.22',
    ]);
    await app.close();
  });

  it('revalidates material when the bounded safety deadline passes', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const first = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(first.statusCode).toBe(200);
    expect(deps.testState.gatewayPolicyMaterialReads()).toBe(1);

    const clock = vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 61_000);
    try {
      const response = await app.inject({
        method: 'GET',
        url: '/api/v1/tunnel/gateway-policy',
        headers: {
          ...gatewayHeaders,
          'if-none-match': first.headers.etag!,
        },
      });
      expect(response.statusCode).toBe(304);
      expect(deps.testState.gatewayPolicyMaterialReads()).toBe(2);
    } finally {
      clock.mockRestore();
      await app.close();
    }
  });

  it('materializes only the session-bound application when the principal is authorized for multiple applications', async () => {
    const deps = dependencies();
    const device: Device = {
      id: deviceId,
      external_id: 'CLIENT-014',
      hostname: 'client-014',
      serial_number: 'SERIAL-014',
      owner_identity_id: identityId,
      device_group: 'Managed-Laptops',
      certificate_serial: '42:A9:91',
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
    const application: Application = {
      id: '77777777-7777-4777-8777-777777777777',
      name: 'Custom listener application',
      fqdn: 'custom-listener.campus.internal',
      business_owner: 'Finance',
      technical_owner: 'Platform',
      criticality: 'high',
      status: 'published',
      vip_address: '10.80.0.20',
      listener_protocol: 'tcp',
      listener_port: 8443,
      backends: [{ name: 'app-a', host: '10.81.0.20', port: 9443, protocol: 'https' }],
      tls_mode: 'reencrypt',
      certificate_profile: 'server_tls',
      logging_profile: 'full',
      metadata: {},
      version: 3,
      created_at: now.toISOString(),
      updated_at: now.toISOString(),
    };
    const otherAuthorizedApplication: Application = {
      ...application,
      id: '88888888-8888-4888-8888-888888888888',
      name: 'Other authorized application',
      fqdn: 'other-authorized.campus.internal',
      vip_address: '10.80.0.21',
      listener_port: 9443,
    };
    const policyFor = (target: Application): Policy => ({
      id: target.id === application.id
        ? '99999999-9999-4999-8999-999999999999'
        : 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      application_id: target.id,
      name: 'managed-device-allow',
      description: '',
      effect: 'allow',
      priority: 100,
      enabled: true,
      principal_mode: 'SELECTED_IDENTITIES',
      allowed_identity_ids: [identityId],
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
    });
    const activeSession: TunnelSession = {
      id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      assertion_id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
      identity_id: identityId,
      user_auth_epoch: 7,
      auth_session_id: sessionId,
      device_id: deviceId,
      application_id: application.id,
      certificate_thumbprint_sha256: thumbprint,
      tunnel_instance_id: tunnelInstanceId,
      tunnel_ip: tunnelIp,
      gateway_id: 'gateway-rack-a-01',
      gateway_service_token_id: serviceTokenId,
      authentication_methods: ['pwd', 'totp'],
      mfa_authenticated_at: now.toISOString(),
      policy_generation: 42,
      source_zone: 'managed_clients',
      status: 'active',
      started_at: now.toISOString(),
      authorization_expires_at: new Date(now.getTime() + 3_600_000).toISOString(),
      lease_expires_at: new Date(now.getTime() + 180_000).toISOString(),
      last_heartbeat_at: now.toISOString(),
      ended_at: null,
      termination_reason: null,
      version: 1,
      created_at: now.toISOString(),
      updated_at: now.toISOString(),
    };
    deps.store.getGatewayPolicyMaterial = async () => ({
      sessions: [activeSession],
      identities: [identity],
      devices: [device],
      credentials: [credential],
      gateway_tokens: [{
        id: serviceTokenId,
        name: 'gateway-a',
        roles: [],
        permissions: ['tunnel:policy'],
        gateway_id: 'gateway-rack-a-01',
        mtls_certificate_thumbprint_sha256: thumbprint,
        expires_at: new Date(now.getTime() + 3_600_000).toISOString(),
        last_used_at: null,
        revoked_at: null,
        created_by: identityId,
        created_at: now.toISOString(),
      }],
      gateway_runtime_states: [currentGatewayPolicyRuntimeState()],
      applications: [application, otherAuthorizedApplication],
      policies: [policyFor(application), policyFor(otherAuthorizedApplication)],
    });
    const app = await buildApp(deps);
    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(response.statusCode).toBe(200);
    const snapshot = response.json();
    const payload = JSON.parse(Buffer.from(snapshot.payload, 'base64url').toString('utf8'));
    expect(payload.policyEpoch).toBe(1);
    expect(payload.tuples).toEqual([
      {
        sourceIp: tunnelIp,
        destinationIp: application.vip_address,
        protocol: 'tcp',
        destinationPort: 8443,
      },
      {
        sourceIp: tunnelIp,
        destinationIp: '10.80.0.53',
        protocol: 'tcp',
        destinationPort: 53,
      },
      {
        sourceIp: tunnelIp,
        destinationIp: '10.80.0.53',
        protocol: 'udp',
        destinationPort: 53,
      },
    ]);
    await app.close();
  });

  it('materializes and signs 300 active sessions into exact gateway firewall tuples', async () => {
    const deps = dependencies();
    const application: Application = {
      id: '77777777-7777-4777-8777-777777777777',
      name: '300-session application',
      fqdn: 'capacity-app.campus.internal',
      business_owner: 'Finance',
      technical_owner: 'Platform',
      criticality: 'high',
      status: 'published',
      vip_address: '10.80.0.20',
      listener_protocol: 'tcp',
      listener_port: 8443,
      backends: [{ name: 'app-a', host: '10.81.0.20', port: 9443, protocol: 'https' }],
      tls_mode: 'reencrypt',
      certificate_profile: 'server_tls',
      logging_profile: 'full',
      metadata: {},
      version: 3,
      created_at: now.toISOString(),
      updated_at: now.toISOString(),
    };
    const policy: Policy = {
      id: '99999999-9999-4999-8999-999999999999',
      application_id: application.id,
      name: 'managed-device-allow',
      description: '',
      effect: 'allow',
      priority: 100,
      enabled: true,
      principal_mode: 'SELECTED_IDENTITIES',
      allowed_identity_ids: [identityId],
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
    const deterministicUuid = (index: number, firstGroup: string) => {
      const hex = index.toString(16).padStart(12, '0');
      return `${firstGroup}-${hex.slice(0, 4)}-4${hex.slice(4, 7)}-8${hex.slice(7, 10)}-${hex}`;
    };
    const sourceIpFor = (index: number) => {
      const hostOrdinal = index + 2;
      const thirdOctet = 10 + Math.floor((hostOrdinal - 1) / 254);
      const fourthOctet = ((hostOrdinal - 1) % 254) + 1;
      return `10.90.${thirdOctet}.${fourthOctet}`;
    };
    const sessions: TunnelSession[] = Array.from({ length: 300 }, (_, index) => ({
      id: deterministicUuid(index + 1, 'bbbbbbbb'),
      assertion_id: deterministicUuid(index + 1, 'cccccccc'),
      identity_id: identityId,
      user_auth_epoch: 7,
      auth_session_id: sessionId,
      device_id: deviceId,
      application_id: application.id,
      certificate_thumbprint_sha256: thumbprint,
      tunnel_instance_id: deterministicUuid(index + 1, 'dddddddd'),
      tunnel_ip: sourceIpFor(index),
      gateway_id: 'gateway-rack-a-01',
      gateway_service_token_id: serviceTokenId,
      authentication_methods: ['pwd', 'totp'],
      mfa_authenticated_at: now.toISOString(),
      policy_generation: 42,
      source_zone: 'managed_clients',
      status: 'active',
      started_at: now.toISOString(),
      authorization_expires_at: new Date(now.getTime() + 3_600_000).toISOString(),
      lease_expires_at: new Date(now.getTime() + 180_000).toISOString(),
      last_heartbeat_at: now.toISOString(),
      ended_at: null,
      termination_reason: null,
      version: 1,
      created_at: now.toISOString(),
      updated_at: now.toISOString(),
    }));
    deps.store.getGatewayPolicyMaterial = async () => ({
      sessions,
      identities: [identity],
      devices: [device],
      credentials: [credential],
      gateway_tokens: [{
        id: serviceTokenId,
        name: 'gateway-a',
        roles: [],
        permissions: ['tunnel:policy'],
        gateway_id: 'gateway-rack-a-01',
        mtls_certificate_thumbprint_sha256: thumbprint,
        expires_at: new Date(now.getTime() + 3_600_000).toISOString(),
        last_used_at: null,
        revoked_at: null,
        created_by: identityId,
        created_at: now.toISOString(),
      }],
      gateway_runtime_states: [currentGatewayPolicyRuntimeState()],
      applications: [application],
      policies: [policy],
    });

    const app = await buildApp(deps);
    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });

    expect(response.statusCode).toBe(200);
    expect(response.headers['x-st-policy-generation']).toBe('1');
    const snapshot = response.json();
    expect(verifyGatewayPolicyEnvelopeSignature(
      snapshot,
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);
    const payload = JSON.parse(Buffer.from(snapshot.payload, 'base64url').toString('utf8'));
    expect(payload.policyEpoch).toBe(1);
    expect(payload.tuples).toHaveLength(900);
    expect(new Set(payload.tuples.map((tuple: GatewayPolicyTuple) => tuple.sourceIp)).size).toBe(300);
    expect(payload.tuples).toContainEqual({
      sourceIp: '10.90.10.2',
      destinationIp: application.vip_address,
      protocol: 'tcp',
      destinationPort: 8443,
    });
    expect(payload.tuples).toContainEqual({
      sourceIp: '10.90.11.47',
      destinationIp: application.vip_address,
      protocol: 'tcp',
      destinationPort: 8443,
    });
    expect(payload.tuples.filter((tuple: GatewayPolicyTuple) =>
      tuple.destinationIp === application.vip_address &&
      tuple.protocol === 'tcp' &&
      tuple.destinationPort === 8443,
    )).toHaveLength(300);
    expect(payload.tuples.filter((tuple: GatewayPolicyTuple) =>
      tuple.destinationIp === '10.80.0.53' &&
      tuple.protocol === 'tcp' &&
      tuple.destinationPort === 53,
    )).toHaveLength(300);
    expect(payload.tuples.filter((tuple: GatewayPolicyTuple) =>
      tuple.destinationIp === '10.80.0.53' &&
      tuple.protocol === 'udp' &&
      tuple.destinationPort === 53,
    )).toHaveLength(300);
    await app.close();
  });
});
