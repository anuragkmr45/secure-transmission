import { validateConfig } from '../src/config.mjs';
import { emptyState, MemoryStateStore } from '../src/state-store.mjs';
import { GatewayAgent } from '../src/gateway-agent.mjs';
import { BrokerError } from '../src/errors.mjs';
import { createHash } from 'node:crypto';

export const IDS = Object.freeze({
  tunnel: '11111111-1111-4111-8111-111111111111',
  tunnel2: '22222222-2222-4222-8222-222222222222',
  device: '33333333-3333-4333-8333-333333333333',
  session: '44444444-4444-4444-8444-444444444444',
  application: '55555555-5555-4555-8555-555555555555',
});

export const NONCE = Buffer.alloc(32, 7).toString('base64url');
export const NONCE_2 = Buffer.alloc(32, 8).toString('base64url');
export const THUMBPRINT = 'ab'.repeat(32);
export const THUMBPRINT_2 = 'cd'.repeat(32);

function canonicalJson(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') return String(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  return `{${Object.keys(value)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
    .join(',')}}`;
}

export function fakePolicyEnvelope(payload = {}) {
  const boundPayload = {
    expiresAt: '2026-07-23T05:10:00.000Z',
    gatewayId: 'vpn-gw-01',
    generation: 1,
    issuedAt: '2026-07-23T05:00:00.000Z',
    policyEpoch: 1,
    schemaVersion: 1,
    tuples: [],
    ...payload,
  };
  for (const key of Object.keys(boundPayload)) {
    if (boundPayload[key] === undefined) delete boundPayload[key];
  }
  return {
    algorithm: 'Ed25519',
    format: 'secure-transmission.gateway-policy.v1',
    keyId: 'policy-test-1',
    payload: Buffer.from(canonicalJson(boundPayload), 'utf8').toString('base64url'),
    signature: Buffer.alloc(64, 11).toString('base64url'),
  };
}

export function fakeAssertion({
  deviceId = IDS.device,
  applicationId = IDS.application,
  audience = 'vpn-gw-01',
  tunnelInstanceId = IDS.tunnel,
  padding = 'x'.repeat(80),
} = {}) {
  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'st+tunnel-assertion' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({
    device_id: deviceId,
    application_id: applicationId,
    aud: audience,
    tunnel_instance_id: tunnelInstanceId,
    padding,
  })).toString('base64url');
  return `${header}.${payload}.${Buffer.alloc(64, 9).toString('base64url')}`;
}

export function testConfig({
  acknowledgement = true,
  runtimeHeartbeat = false,
  poolCidr = '10.64.1.0/24',
  serverIp = '10.64.1.1',
  runtimeMaximumSessions = 100,
  maxConcurrentAuthorizations = runtimeHeartbeat ? runtimeMaximumSessions : 512,
  stateStore: suppliedStateStore = null,
  legacyManagement = false,
} = {}) {
  return validateConfig({
    version: 1,
    gatewayId: 'vpn-gw-01',
    ...(legacyManagement
      ? {
          management: {
            socketPath: '/run/openvpn/gateway.sock',
            socketOwnerUid: 997,
            passwordFile: '/run/credentials/management-password',
            blockTimeoutMs: 5000,
          },
        }
      : {
          strongSwan: {
            viciSocketPath: '/run/charon.vici',
            viciSocketOwnerUid: 0,
            admissionSocketPath: '/run/secure-transmission-gateway-agent/admissions.sock',
            swanctlPath: '/usr/sbin/swanctl',
            xfrmInterfaceName: 'stxfrm0',
            xfrmInterfaceId: 1001,
            classicalSecurityProfileId: 'ikev2-classical-p384-aes256gcm-sha384-v1',
            pqcSecurityProfileId: 'ikev2-hybrid-mlkem768-aes256gcm-sha384-v1',
            eventBlockTimeoutMs: 5000,
          },
        }),
    broker: {
      baseUrl: 'https://broker.internal/api/v1/',
      serverName: 'broker.internal',
      caFile: '/run/credentials/ca.pem',
      clientCertificateFile: '/run/credentials/client.pem',
      clientKeyFile: '/run/credentials/client.key',
      bearerTokenFile: '/run/credentials/token',
      requestTimeoutMs: 5000,
    },
    pool: {
      cidr: poolCidr,
      serverIp,
      reservedIps: [],
    },
    policyDelivery: {
      runtimeDirectory: '/run/secure-transmission-gateway-agent',
      inboxFile: '/run/secure-transmission-gateway-agent/gateway-policy.json',
      pollIntervalMs: 3000,
      maxStalenessMs: 120_000,
      maximumResponseBytes: 20_000_000,
      ...(acknowledgement
        ? {
            acknowledgement: {
              file: '/run/secure-transmission/firewall-apply-ack.json',
              keyringFile: '/run/credentials/firewall-ack-keyring.json',
              pollIntervalMs: 100,
              maximumStalenessMs: 1000,
              waitTimeoutMs: 1000,
              futureClockSkewMs: 1000,
            },
          }
        : {}),
    },
    stateFile: '/var/lib/secure-transmission-gateway-agent/state.json',
    ...(runtimeHeartbeat
      ? {
          runtimeHeartbeat: {
            intervalMs: 1000,
            maximumLeaseMs: 20_000,
            maximumSessions: runtimeMaximumSessions,
          },
        }
      : {}),
    heartbeatIntervalMs: 30_000,
    revocationPollIntervalMs: 3000,
    revocationMaxStalenessMs: 30_000,
    revocationPageSize: 250,
    maxConcurrentAuthorizations,
    establishmentTimeoutMs: 30_000,
  });
}

export class MockManagement {
  constructor(trace = []) {
    this.trace = trace;
    this.authorizations = [];
    this.denials = [];
    this.kills = [];
    this.closed = false;
  }

  async authorize(cid, kid, ip, netmask) {
    this.trace.push('management.authorize');
    this.authorizations.push({ cid, kid, ip, netmask });
  }

  async deny(cid, kid, reason) {
    this.denials.push({ cid, kid, reason });
  }

  async kill(cid) {
    this.kills.push(cid);
  }

  close() {
    this.closed = true;
  }
}

export class MockBroker {
  constructor(clock, trace = []) {
    this.clock = clock;
    this.trace = trace;
    this.redeems = [];
    this.heartbeats = [];
    this.terminations = [];
    this.revocationPage = { items: [], nextSequence: 0 };
    this.policyEnvelope = fakePolicyEnvelope();
    this.policyEtag = '"st-gateway-policy-1"';
    this.policyGeneration = 1;
    this.policyNotModified = false;
    this.policyFetches = 0;
    this.redeemError = null;
    this.heartbeatError = null;
    this.policyError = null;
    this.gatewayHeartbeats = [];
    this.gatewayHeartbeatError = null;
    this.gatewayDesiredState = 'active';
    this.gatewayEffectiveAccepting = true;
    this.gatewayEffectiveAcceptingOverride = null;
    this.gatewayHeartbeatSequence = 0;
    this.gatewayHeartbeatSequenceOverride = null;
    this.gatewayControlVersion = 1;
    this.gatewayGatewayId = 'vpn-gw-01';
  }

  advancePolicyGeneration() {
    this.policyGeneration += 1;
    this.policyEtag = `"st-gateway-policy-${this.policyGeneration}"`;
    this.policyEnvelope = fakePolicyEnvelope({
      generation: this.policyGeneration,
      policyEpoch: this.policyGeneration,
      tuples: this.redeems.map(input => input.tunnelIp).flatMap(sourceIp => [
        { sourceIp, destinationIp: '10.80.0.20', protocol: 'tcp', destinationPort: 443 },
        { sourceIp, destinationIp: '10.80.0.53', protocol: 'tcp', destinationPort: 53 },
        { sourceIp, destinationIp: '10.80.0.53', protocol: 'udp', destinationPort: 53 },
      ]),
    });
  }

  session(input, sessionId = IDS.session) {
    const now = this.clock();
    return {
      sessionId,
      requiredPolicy: { minimumEpoch: this.policyGeneration, applicationIp: '10.80.0.20', applicationPort: 443, dnsIp: '10.80.0.53' },
      deviceId: input.deviceId,
      applicationId: input.applicationId,
      certificateThumbprint: input.certificateThumbprint,
      tunnelInstanceId: input.tunnelInstanceId,
      tunnelIp: input.tunnelIp,
      gatewayId: 'vpn-gw-01',
      authorizationExpiresAt: new Date(now.getTime() + 8 * 60 * 60 * 1000).toISOString(),
      leaseExpiresAt: new Date(now.getTime() + 180_000).toISOString(),
    };
  }

  async redeem(input) {
    this.trace.push('broker.redeem');
    this.redeems.push({ ...input });
    if (this.redeemError !== null) throw this.redeemError;
    this.advancePolicyGeneration();
    return this.session(input);
  }

  async heartbeat(input) {
    this.heartbeats.push({ ...input });
    if (this.heartbeatError !== null) throw this.heartbeatError;
    return this.session(input, input.sessionId);
  }

  async terminate(sessionId, reason) {
    this.terminations.push({ sessionId, reason });
    return { session_id: sessionId, gateway_id: 'vpn-gw-01', status: 'terminated' };
  }

  async revocations() {
    return this.revocationPage;
  }

  async gatewayPolicy() {
    this.trace.push('broker.gatewayPolicy');
    this.policyFetches += 1;
    if (this.policyError !== null) throw this.policyError;
    if (this.policyNotModified) {
      return {
        modified: false,
        etag: this.policyEtag,
        generation: this.policyGeneration,
        policyEpoch: JSON.parse(Buffer.from(this.policyEnvelope.payload, 'base64url').toString('utf8')).policyEpoch,
        policyPayloadSha256: createHash('sha256')
          .update(Buffer.from(this.policyEnvelope.payload, 'base64url'))
          .digest('hex'),
      };
    }
    return {
      modified: true,
      envelope: structuredClone(this.policyEnvelope),
      etag: this.policyEtag,
      generation: this.policyGeneration,
      policyEpoch: JSON.parse(Buffer.from(this.policyEnvelope.payload, 'base64url').toString('utf8')).policyEpoch,
      policyPayloadSha256: createHash('sha256')
        .update(Buffer.from(this.policyEnvelope.payload, 'base64url'))
        .digest('hex'),
    };
  }

  async gatewayHeartbeat(input) {
    this.trace.push('broker.gatewayHeartbeat');
    this.gatewayHeartbeats.push(structuredClone(input));
    if (this.gatewayHeartbeatError !== null) {
      throw this.gatewayHeartbeatError;
    }
    this.gatewayHeartbeatSequence += 1;
    return {
      gatewayId: this.gatewayGatewayId,
      desiredState: this.gatewayDesiredState,
      effectiveAcceptingNewSessions:
        this.gatewayEffectiveAcceptingOverride
        ?? (
          this.gatewayDesiredState === 'active'
          && this.gatewayEffectiveAccepting
          && input.acceptingNewSessions
        ),
      leaseExpiresAt: new Date(
        this.clock().getTime() + 15_000,
      ).toISOString(),
      heartbeatSequence:
        this.gatewayHeartbeatSequenceOverride
        ?? this.gatewayHeartbeatSequence,
      controlVersion: this.gatewayControlVersion,
    };
  }
}

export class MockPolicyInbox {
  constructor(trace = []) {
    this.trace = trace;
    this.writes = [];
    this.writeError = null;
  }

  async write(envelope) {
    this.trace.push('policyInbox.write');
    if (this.writeError !== null) throw this.writeError;
    this.writes.push(structuredClone(envelope));
  }
}

export class MockPolicyAcknowledgement {
  constructor(trace = []) {
    this.trace = trace;
    this.status = 'applied';
    this.error = null;
    this.reads = [];
    this.generationOverride = null;
    this.policyEpochOverride = null;
    this.policyPayloadSha256Override = null;
  }

  async read(expected) {
    this.trace.push('policyAcknowledgement.read');
    this.reads.push(structuredClone(expected));
    if (this.error !== null) throw this.error;
    return {
      schemaVersion: 1,
      gatewayId: 'vpn-gw-01',
      highWaterGeneration:
        this.generationOverride ?? expected.generation,
      generation:
        this.status === 'failClosed' ? null : this.generationOverride ?? expected.generation,
      policyEpoch:
        this.status === 'failClosed' ? null : this.policyEpochOverride ?? expected.policyEpoch,
      policyPayloadSha256:
        this.status === 'failClosed' ? null : this.policyPayloadSha256Override ?? expected.policyPayloadSha256,
      policyExpiresAt:
        this.status === 'failClosed' ? null : '2026-07-23T05:10:00.000Z',
      kernelAppliedAt: new Date(expected.nowMs).toISOString(),
      status: this.status,
    };
  }
}

export class MemoryLogger {
  constructor() {
    this.records = [];
  }

  info(event, fields = {}) {
    this.records.push({ level: 'info', event, fields });
  }

  warn(event, fields = {}) {
    this.records.push({ level: 'warn', event, fields });
  }

  error(event, fields = {}) {
    this.records.push({ level: 'error', event, fields });
  }
}

export function connectEvent({
  cid = 1,
  kid = 0,
  tunnelInstanceId = IDS.tunnel,
  nonce = NONCE,
  assertion = fakeAssertion({ tunnelInstanceId }),
  thumbprint = THUMBPRINT,
  sessionState = 'Initial',
  externalSession = 'openvpn-session-A123456789',
} = {}) {
  return {
    type: 'CONNECT',
    cid,
    kid,
    env: new Map([
      ['username', `${tunnelInstanceId}.${nonce}`],
      ['password', assertion],
      ['tls_digest_sha256_0', thumbprint],
      ['session_state', sessionState],
      ['session_id', externalSession],
    ]),
  };
}

export function reauthEvent({
  cid = 1,
  kid = 1,
  tunnelInstanceId = IDS.tunnel,
  nonce = NONCE,
  thumbprint = THUMBPRINT,
  externalSession = 'openvpn-session-A123456789',
  password = 'openvpn-generated-auth-token',
} = {}) {
  return {
    type: 'REAUTH',
    cid,
    kid,
    env: new Map([
      ['username', `${tunnelInstanceId}.${nonce}`],
      ['password', password],
      ['tls_digest_sha256_0', thumbprint],
      ['session_state', 'Authenticated'],
      ['session_id', externalSession],
    ]),
  };
}

export async function createReadyAgent({
  broker: suppliedBroker = null,
  management: suppliedManagement = null,
  now = new Date('2026-07-23T05:00:00.000Z'),
  acknowledgement = true,
  runtimeHeartbeat = false,
  poolCidr = '10.64.1.0/24',
  serverIp = '10.64.1.1',
  runtimeMaximumSessions = 100,
  maxConcurrentAuthorizations = runtimeHeartbeat ? runtimeMaximumSessions : 512,
  stateStore: suppliedStateStore = null,
} = {}) {
  const config = testConfig({
    acknowledgement,
    runtimeHeartbeat,
    poolCidr,
    serverIp,
    runtimeMaximumSessions,
    maxConcurrentAuthorizations,
  });
  let current = new Date(now);
  const clock = () => new Date(current);
  const trace = [];
  const management = suppliedManagement ?? new MockManagement(trace);
  const broker = suppliedBroker ?? new MockBroker(clock, trace);
  const policyInbox = new MockPolicyInbox(trace);
  const policyAcknowledgement = acknowledgement
    ? new MockPolicyAcknowledgement(trace)
    : null;
  const logger = new MemoryLogger();
  const stateStore = suppliedStateStore ?? new MemoryStateStore(emptyState(config.gatewayId, config.pool.cidr));
  const agent = new GatewayAgent({
    config,
    management,
    broker,
    policyInbox,
    policyAcknowledgement,
    stateStore,
    logger,
    clock,
  });
  await agent.initialize();
  await agent.pollRevocations();
  await agent.pollPolicy();
  return {
    agent,
    config,
    management,
    broker,
    policyInbox,
    policyAcknowledgement,
    logger,
    stateStore,
    clock,
    trace,
    advance(milliseconds) {
      current = new Date(current.getTime() + milliseconds);
    },
  };
}

export function brokerUnavailable() {
  return new BrokerError('BROKER_UNAVAILABLE', 'broker unavailable');
}
