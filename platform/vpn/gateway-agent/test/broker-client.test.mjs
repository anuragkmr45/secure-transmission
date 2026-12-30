import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import {
  SessionBrokerClient,
  createMtlsJsonTransport,
} from '../src/broker-client.mjs';
import { fakePolicyEnvelope, IDS, THUMBPRINT } from './helpers.mjs';

function response(overrides = {}) {
  return {
    session_id: IDS.session,
    assertion_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    identity_id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    user_auth_epoch: 7,
    device_id: IDS.device,
    application_id: IDS.application,
    certificate_thumbprint_sha256: THUMBPRINT,
    tunnel_instance_id: IDS.tunnel,
    tunnel_ip: '10.64.1.2',
    gateway_id: 'vpn-gw-01',
    authentication_methods: ['pwd', 'totp'],
    mfa_authenticated_at: '2026-07-23T05:00:00.000Z',
    policy_generation: 42,
    source_zone: 'vpn-clients',
    status: 'active',
    started_at: '2026-07-23T05:00:01.000Z',
    authorization_expires_at: '2026-07-23T13:00:00.000Z',
    lease_expires_at: '2026-07-23T05:03:00.000Z',
    version: 3,
    ...overrides,
  };
}

function redemption(overrides = {}) {
  return response({ required_policy: {
    minimum_epoch: 9, application_ip: '10.80.0.20', application_port: 443, dns_ip: '10.80.0.53',
  }, ...overrides });
}

test('redemption always supplies immutable gateway and observed certificate bindings', async () => {
  const calls = [];
  const client = new SessionBrokerClient({
    gatewayId: 'vpn-gw-01',
    requestJson: async (method, path, body) => {
      calls.push({ method, path, body });
      return redemption();
    },
  });
  await client.redeem({
    assertion: `${'a'.repeat(50)}.${'b'.repeat(50)}.${'c'.repeat(50)}`,
    deviceId: IDS.device,
    applicationId: IDS.application,
    certificateThumbprint: THUMBPRINT,
    tunnelInstanceId: IDS.tunnel,
    clientNonce: Buffer.alloc(32).toString('base64url'),
    tunnelIp: '10.64.1.2',
  });
  assert.equal(calls[0].body.gateway_id, 'vpn-gw-01');
  assert.equal(calls[0].body.application_id, IDS.application);
  assert.equal(calls[0].body.certificate_thumbprint_sha256, THUMBPRINT);
  assert.equal(calls[0].path, '/tunnel/assertions/redeem');
});

test('mismatched broker response fails closed', async () => {
  const client = new SessionBrokerClient({
    gatewayId: 'vpn-gw-01',
    requestJson: async () => redemption({ gateway_id: 'vpn-gw-02' }),
  });
  await assert.rejects(() => client.redeem({
    assertion: `${'a'.repeat(50)}.${'b'.repeat(50)}.${'c'.repeat(50)}`,
    deviceId: IDS.device,
    applicationId: IDS.application,
    certificateThumbprint: THUMBPRINT,
    tunnelInstanceId: IDS.tunnel,
    clientNonce: Buffer.alloc(32).toString('base64url'),
    tunnelIp: '10.64.1.2',
  }), /mismatched/u);
});

test('mismatched application-bound broker response fails closed', async () => {
  const client = new SessionBrokerClient({
    gatewayId: 'vpn-gw-01',
    requestJson: async () => redemption({ application_id: '66666666-6666-4666-8666-666666666666' }),
  });
  await assert.rejects(() => client.redeem({
    assertion: `${'a'.repeat(50)}.${'b'.repeat(50)}.${'c'.repeat(50)}`,
    deviceId: IDS.device,
    applicationId: IDS.application,
    certificateThumbprint: THUMBPRINT,
    tunnelInstanceId: IDS.tunnel,
    clientNonce: Buffer.alloc(32).toString('base64url'),
    tunnelIp: '10.64.1.2',
  }), /mismatched/u);
});

test('redemption without an application binding fails before broker I/O', async () => {
  let calls = 0;
  const client = new SessionBrokerClient({
    gatewayId: 'vpn-gw-01',
    requestJson: async () => {
      calls += 1;
      return redemption();
    },
  });
  await assert.rejects(() => client.redeem({
    assertion: `${'a'.repeat(50)}.${'b'.repeat(50)}.${'c'.repeat(50)}`,
    deviceId: IDS.device,
    certificateThumbprint: THUMBPRINT,
    tunnelInstanceId: IDS.tunnel,
    clientNonce: Buffer.alloc(32).toString('base64url'),
    tunnelIp: '10.64.1.2',
  }), /applicationId/u);
  assert.equal(calls, 0);
});

test('session broker responses reject unknown members before local state mutation', async () => {
  const client = new SessionBrokerClient({
    gatewayId: 'vpn-gw-01',
    requestJson: async () => redemption({ injected_admin_override: true }),
  });
  await assert.rejects(
    () => client.redeem({
      assertion: `${'a'.repeat(50)}.${'b'.repeat(50)}.${'c'.repeat(50)}`,
      deviceId: IDS.device,
      applicationId: IDS.application,
      certificateThumbprint: THUMBPRINT,
      tunnelInstanceId: IDS.tunnel,
      clientNonce: Buffer.alloc(32).toString('base64url'),
      tunnelIp: '10.64.1.2',
    }),
    (error) => error.code === 'INVALID_BROKER_RESPONSE' && error.rejected,
  );
});

test('session broker responses reject malformed MFA and policy envelope fields', async () => {
  for (const overrides of [
    { assertion_id: 'AAAAAAAA-aaaa-4aaa-8aaa-aaaaaaaaaaaa' },
    { identity_id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbz' },
    { application_id: 'not-a-uuid' },
    { user_auth_epoch: 0 },
    { authentication_methods: ['pwd'] },
    { authentication_methods: ['pwd', 'totp', 'totp'] },
    { mfa_authenticated_at: '2026-07-23T05:00:00Z' },
    { mfa_authenticated_at: '2026-07-23T05:00:02.000Z' },
    { policy_generation: 0 },
    { required_policy: undefined },
    { required_policy: { minimum_epoch: 1, application_ip: '10.80.0.20', application_port: 0, dns_ip: '10.80.0.53' } },
    { required_policy: { minimum_epoch: 0, application_ip: '10.80.0.20', application_port: 443, dns_ip: '10.80.0.53' } },
    { source_zone: 'managed clients' },
    { started_at: '2026-07-23T05:00:01Z' },
    { version: 0 },
  ]) {
    const client = new SessionBrokerClient({
      gatewayId: 'vpn-gw-01',
      requestJson: async () => redemption(overrides),
    });
    await assert.rejects(
      () => client.redeem({
        assertion: `${'a'.repeat(50)}.${'b'.repeat(50)}.${'c'.repeat(50)}`,
        deviceId: IDS.device,
        applicationId: IDS.application,
        certificateThumbprint: THUMBPRINT,
        tunnelInstanceId: IDS.tunnel,
        clientNonce: Buffer.alloc(32).toString('base64url'),
        tunnelIp: '10.64.1.2',
      }),
      (error) => error.code === 'INVALID_BROKER_RESPONSE' && error.rejected,
    );
  }
});

test('session broker responses reject stale or future-dated active leases at receipt', async () => {
  const now = () => new Date('2026-07-23T05:01:00.000Z');
  for (const overrides of [
    { lease_expires_at: '2026-07-23T05:00:59.999Z' },
    { authorization_expires_at: '2026-07-23T05:00:59.999Z' },
    {
      mfa_authenticated_at: '2026-07-23T05:01:31.001Z',
      started_at: '2026-07-23T05:01:32.000Z',
      lease_expires_at: '2026-07-23T05:03:00.000Z',
    },
    {
      started_at: '2026-07-23T05:01:31.001Z',
      lease_expires_at: '2026-07-23T05:03:00.000Z',
    },
  ]) {
    const client = new SessionBrokerClient({
      gatewayId: 'vpn-gw-01',
      requestJson: async () => redemption(overrides),
      clock: now,
    });
    await assert.rejects(
      () => client.redeem({
        assertion: `${'a'.repeat(50)}.${'b'.repeat(50)}.${'c'.repeat(50)}`,
        deviceId: IDS.device,
        applicationId: IDS.application,
        certificateThumbprint: THUMBPRINT,
        tunnelInstanceId: IDS.tunnel,
        clientNonce: Buffer.alloc(32).toString('base64url'),
        tunnelIp: '10.64.1.2',
      }),
      (error) => error.code === 'INVALID_BROKER_RESPONSE' && error.rejected,
    );
  }
});

test('termination broker responses use the same strict session envelope validation', async () => {
  for (const overrides of [
    { status: 'active' },
    { status: 'revoked' },
    { gateway_id: 'vpn-gw-02', status: 'terminated' },
    { session_id: '66666666-6666-4666-8666-666666666666', status: 'terminated' },
    { status: 'terminated', authentication_methods: ['pwd'] },
    { status: 'terminated', source_zone: 'managed clients' },
    { status: 'terminated', policy_generation: 0 },
    { status: 'terminated', lease_expires_at: '2026-07-23T05:03:00Z' },
  ]) {
    const client = new SessionBrokerClient({
      gatewayId: 'vpn-gw-01',
      requestJson: async () => response(overrides),
    });
    await assert.rejects(
      () => client.terminate(IDS.session, 'client_disconnect'),
      (error) => error.code === 'INVALID_BROKER_RESPONSE' && error.rejected,
    );
  }

  const client = new SessionBrokerClient({
    gatewayId: 'vpn-gw-01',
    requestJson: async () => response({ status: 'terminated' }),
  });
  assert.equal(
    (await client.terminate(IDS.session, 'client_disconnect')).status,
    'terminated',
  );
});

test('gateway runtime heartbeat publishes exact readiness fields and validates the returned control lease', async () => {
  const calls = [];
  const client = new SessionBrokerClient({
    gatewayId: 'vpn-gw-01',
    requestJson: async (method, path, body) => {
      calls.push({ method, path, body });
      return {
        gateway_id: 'vpn-gw-01',
        desired_state: 'active',
        effective_accepting_new_sessions: true,
        lease_expires_at: '2026-07-23T06:00:15.000Z',
        heartbeat_sequence: 9,
        control_version: 3,
      };
    },
  });
  const result = await client.gatewayHeartbeat({
    reportedState: 'ready',
    acceptingNewSessions: true,
    activeSessions: 20,
    maximumSessions: 100,
    policyGeneration: 42,
    policyEpoch: 7,
    firewallGeneration: 42,
  });
  assert.deepEqual(calls, [{
    method: 'POST',
    path: '/tunnel/gateways/heartbeat',
    body: {
      reported_state: 'ready',
      accepting_new_sessions: true,
      active_sessions: 20,
      maximum_sessions: 100,
      policy_generation: 42,
      policy_epoch: 7,
      firewall_generation: 42,
    },
  }]);
  assert.deepEqual(result, {
    gatewayId: 'vpn-gw-01',
    desiredState: 'active',
    effectiveAcceptingNewSessions: true,
    leaseExpiresAt: '2026-07-23T06:00:15.000Z',
    heartbeatSequence: 9,
    controlVersion: 3,
  });
});

test('gateway runtime heartbeat rejects malformed local readiness before broker publication', async () => {
  const calls = [];
  const client = new SessionBrokerClient({
    gatewayId: 'vpn-gw-01',
    requestJson: async (method, path, body) => {
      calls.push({ method, path, body });
      return {};
    },
  });
  const valid = {
    reportedState: 'ready',
    acceptingNewSessions: true,
    activeSessions: 20,
    maximumSessions: 100,
    policyGeneration: 42,
    policyEpoch: 7,
    firewallGeneration: 42,
  };
  for (const patch of [
    { reportedState: 'unknown' },
    { acceptingNewSessions: 'true' },
    { activeSessions: -1 },
    { activeSessions: 1_000_001 },
    { maximumSessions: 0 },
    { activeSessions: 101 },
    { policyGeneration: 0 },
    { policyEpoch: 0 },
    { firewallGeneration: 41 },
    { firewallGeneration: 43 },
    { reportedState: 'degraded' },
    { activeSessions: 100 },
  ]) {
    await assert.rejects(
      () => client.gatewayHeartbeat({ ...valid, ...patch }),
      { code: 'INVALID_GATEWAY_RUNTIME_HEARTBEAT_INPUT' },
    );
  }
  await assert.rejects(
    () => client.gatewayHeartbeat({ ...valid, unexpected: true }),
    /unsupported or missing fields/u,
  );
  assert.deepEqual(calls, []);
});

test('gateway runtime heartbeat rejects mismatched or unsafe broker control responses', async () => {
  for (const responseValue of [
    {
      gateway_id: 'vpn-gw-02',
      desired_state: 'active',
      effective_accepting_new_sessions: false,
      lease_expires_at: '2026-07-23T06:00:15.000Z',
      heartbeat_sequence: 1,
      control_version: 1,
    },
    {
      gateway_id: 'vpn-gw-01',
      desired_state: 'disabled',
      effective_accepting_new_sessions: true,
      lease_expires_at: '2026-07-23T06:00:15.000Z',
      heartbeat_sequence: 1,
      control_version: 1,
    },
  ]) {
    const client = new SessionBrokerClient({
      gatewayId: 'vpn-gw-01',
      requestJson: async () => responseValue,
    });
    await assert.rejects(
      () => client.gatewayHeartbeat({
        reportedState: 'ready',
        acceptingNewSessions: true,
        activeSessions: 0,
        maximumSessions: 100,
        policyGeneration: 1,
        policyEpoch: 1,
        firewallGeneration: 1,
      }),
      /invalid gateway runtime heartbeat response/u,
    );
  }
});

test('gateway runtime heartbeat rejects noncanonical control lease timestamps', async () => {
  const client = new SessionBrokerClient({
    gatewayId: 'vpn-gw-01',
    requestJson: async () => ({
      gateway_id: 'vpn-gw-01',
      desired_state: 'active',
      effective_accepting_new_sessions: false,
      lease_expires_at: '2026-07-23T06:00:15Z',
      heartbeat_sequence: 1,
      control_version: 1,
    }),
  });
  await assert.rejects(
    () => client.gatewayHeartbeat({
      reportedState: 'degraded',
      acceptingNewSessions: false,
      activeSessions: 0,
      maximumSessions: 100,
      policyGeneration: 1,
      policyEpoch: 1,
      firewallGeneration: 0,
    }),
    /lease_expires_at is invalid/u,
  );
});

test('revocation pages reject replayed, unordered, and cursor-jumping broker events', async () => {
  for (const page of [
    {
      next_sequence: 7,
      items: [{
        sequence: 5,
        gateway_id: 'vpn-gw-01',
        session_id: IDS.session,
        tunnel_ip: '10.64.1.2',
        reason: 'device_revoked',
        occurred_at: '2026-07-23T06:00:15.000Z',
      }],
    },
    {
      next_sequence: 10,
      items: [{
        sequence: 9,
        gateway_id: 'vpn-gw-01',
        session_id: IDS.session,
        tunnel_ip: '10.64.1.2',
        reason: 'device_revoked',
        occurred_at: '2026-07-23T06:00:15.000Z',
      }, {
        sequence: 9,
        gateway_id: 'vpn-gw-01',
        session_id: IDS.session,
        tunnel_ip: '10.64.1.3',
        reason: 'user_disabled',
        occurred_at: '2026-07-23T06:00:16.000Z',
      }],
    },
    {
      next_sequence: 10,
      items: [{
        sequence: 10,
        gateway_id: 'vpn-gw-01',
        session_id: IDS.session,
        tunnel_ip: '10.64.1.2',
        reason: 'device_revoked',
        occurred_at: '2026-07-23T06:00:15.000Z',
      }, {
        sequence: 8,
        gateway_id: 'vpn-gw-01',
        session_id: IDS.session,
        tunnel_ip: '10.64.1.3',
        reason: 'user_disabled',
        occurred_at: '2026-07-23T06:00:16.000Z',
      }],
    },
    {
      next_sequence: 8,
      items: [{
        sequence: 9,
        gateway_id: 'vpn-gw-01',
        session_id: IDS.session,
        tunnel_ip: '10.64.1.2',
        reason: 'device_revoked',
        occurred_at: '2026-07-23T06:00:15.000Z',
      }],
    },
    {
      next_sequence: 8,
      items: [],
    },
    {
      next_sequence: 7,
      items: [],
      injected_admin_override: true,
    },
    {
      next_sequence: 8,
      items: [{
        sequence: 8,
        gateway_id: 'vpn-gw-01',
        session_id: IDS.session,
        tunnel_ip: '10.64.1.2',
        reason: 'device_revoked',
        occurred_at: '2026-07-23T06:00:15.000Z',
        injected_admin_override: true,
      }],
    },
  ]) {
    const client = new SessionBrokerClient({
      gatewayId: 'vpn-gw-01',
      requestJson: async () => page,
    });
    await assert.rejects(
      () => client.revocations(7, 100),
      (error) => error.code === 'INVALID_BROKER_RESPONSE' && error.rejected,
    );
  }
});

test('gateway policy retains the validated ETag and turns a matching 304 into unchanged freshness', async () => {
  const calls = [];
  const envelope = fakePolicyEnvelope();
  let invocation = 0;
  const client = new SessionBrokerClient({
    gatewayId: 'vpn-gw-01',
    policyMaximumResponseBytes: 19_000_000,
    requestJson: async (method, path, body, options) => {
      calls.push({ method, path, body, options });
      invocation += 1;
      return invocation === 1
        ? {
            statusCode: 200,
            etag: '"st-gateway-policy-1"',
            value: envelope,
          }
        : {
            statusCode: 304,
            etag: '"st-gateway-policy-1"',
            value: null,
          };
    },
  });
  const payloadSha256 = createHash('sha256')
    .update(Buffer.from(envelope.payload, 'base64url'))
    .digest('hex');
  assert.deepEqual(await client.gatewayPolicy(), {
    modified: true,
    envelope,
    etag: '"st-gateway-policy-1"',
    generation: 1,
    policyEpoch: 1,
    policyPayloadSha256: payloadSha256,
  });
  assert.deepEqual(await client.gatewayPolicy(), {
    modified: false,
    etag: '"st-gateway-policy-1"',
    generation: 1,
    policyEpoch: 1,
    policyPayloadSha256: payloadSha256,
  });
  assert.deepEqual(calls, [{
    method: 'GET',
    path: '/tunnel/gateway-policy',
    body: undefined,
    options: {
      maximumResponseBytes: 19_000_000,
      returnMetadata: true,
      acceptNotModified: true,
    },
  }, {
    method: 'GET',
    path: '/tunnel/gateway-policy',
    body: undefined,
    options: {
      maximumResponseBytes: 19_000_000,
      returnMetadata: true,
      acceptNotModified: true,
      ifNoneMatch: '"st-gateway-policy-1"',
    },
  }]);
});

test('gateway policy rejects malformed broker envelopes before delivery', async () => {
  const invalid = { ...fakePolicyEnvelope(), payload: 'padded==' };
  const client = new SessionBrokerClient({
    gatewayId: 'vpn-gw-01',
    requestJson: async () => ({
      statusCode: 200,
      etag: '"st-gateway-policy-1"',
      value: invalid,
    }),
  });
  await assert.rejects(
    () => client.gatewayPolicy(),
    (error) => error.code === 'INVALID_GATEWAY_POLICY_ENVELOPE' && error.rejected,
  );
});

test('gateway policy rejects malformed, payload-mismatched, and changed 304 ETags', async () => {
  const noncanonicalPayload = {
    ...fakePolicyEnvelope(),
    payload: Buffer.from(JSON.stringify({
      schemaVersion: 1,
      gatewayId: 'vpn-gw-01',
      generation: 1,
      policyEpoch: 1,
      issuedAt: '2026-07-23T05:00:00.000Z',
      expiresAt: '2026-07-23T05:10:00.000Z',
      tuples: [],
    }, null, 2), 'utf8').toString('base64url'),
  };
  for (const responseValue of [
    {
      statusCode: 200,
      etag: 'W/"st-gateway-policy-1"',
      value: fakePolicyEnvelope(),
    },
    {
      statusCode: 200,
      etag: '"st-gateway-policy-2"',
      value: fakePolicyEnvelope({ generation: 1 }),
    },
    {
      statusCode: 200,
      etag: '"st-gateway-policy-1"',
      value: fakePolicyEnvelope({ policyEpoch: undefined }),
    },
    {
      statusCode: 200,
      etag: '"st-gateway-policy-1"',
      value: fakePolicyEnvelope({ policyEpoch: 0 }),
    },
    {
      statusCode: 200,
      etag: '"st-gateway-policy-1"',
      value: fakePolicyEnvelope({ injected_admin_override: true }),
    },
    {
      statusCode: 200,
      etag: '"st-gateway-policy-1"',
      value: fakePolicyEnvelope({
        issuedAt: '2026-07-23T05:00:00.000Z',
        expiresAt: '2026-07-23T05:00:00.000Z',
      }),
    },
    {
      statusCode: 200,
      etag: '"st-gateway-policy-1"',
      value: fakePolicyEnvelope({ tuples: new Array(100_001).fill(null) }),
    },
    {
      statusCode: 200,
      etag: '"st-gateway-policy-1"',
      value: noncanonicalPayload,
    },
  ]) {
    const client = new SessionBrokerClient({
      gatewayId: 'vpn-gw-01',
      requestJson: async () => responseValue,
    });
    await assert.rejects(
      () => client.gatewayPolicy(),
      (error) => error.code === 'INVALID_GATEWAY_POLICY_RESPONSE' && error.rejected,
    );
  }

  let invocation = 0;
  const client = new SessionBrokerClient({
    gatewayId: 'vpn-gw-01',
    requestJson: async () => {
      invocation += 1;
      return invocation === 1
        ? {
            statusCode: 200,
            etag: '"st-gateway-policy-1"',
            value: fakePolicyEnvelope(),
          }
        : {
            statusCode: 304,
            etag: '"st-gateway-policy-2"',
            value: null,
          };
    },
  });
  await client.gatewayPolicy();
  await assert.rejects(
    () => client.gatewayPolicy(),
    (error) => error.code === 'INVALID_GATEWAY_POLICY_RESPONSE' && error.rejected,
  );
});

test('gateway policy rejects signed policy epoch regression before delivery', async () => {
  let invocation = 0;
  const client = new SessionBrokerClient({
    gatewayId: 'vpn-gw-01',
    requestJson: async () => {
      invocation += 1;
      return invocation === 1
        ? {
            statusCode: 200,
            etag: '"st-gateway-policy-1"',
            value: fakePolicyEnvelope({ generation: 1, policyEpoch: 2 }),
          }
        : {
            statusCode: 200,
            etag: '"st-gateway-policy-2"',
            value: fakePolicyEnvelope({ generation: 2, policyEpoch: 1 }),
          };
    },
  });
  assert.equal((await client.gatewayPolicy()).policyEpoch, 2);
  await assert.rejects(
    () => client.gatewayPolicy(),
    (error) =>
      error.code === 'INVALID_GATEWAY_POLICY_RESPONSE'
      && error.rejected
      && /policy epoch regressed/u.test(error.message),
  );
});

test('gateway policy rejects malformed signed tuple payloads before delivery', async (context) => {
  const malformedTuples = [
    {
      name: 'non-object tuple',
      tuples: [null],
    },
    {
      name: 'unsafe source IP',
      tuples: [{
        sourceIp: '10.064.1.2',
        destinationIp: '10.80.0.20',
        protocol: 'tcp',
        destinationPort: 443,
      }],
    },
    {
      name: 'unsupported protocol',
      tuples: [{
        sourceIp: '10.64.1.2',
        destinationIp: '10.80.0.20',
        protocol: 'icmp',
        destinationPort: 443,
      }],
    },
    {
      name: 'out-of-range port',
      tuples: [{
        sourceIp: '10.64.1.2',
        destinationIp: '10.80.0.20',
        protocol: 'tcp',
        destinationPort: 65_536,
      }],
    },
    {
      name: 'extra tuple field',
      tuples: [{
        sourceIp: '10.64.1.2',
        destinationIp: '10.80.0.20',
        protocol: 'tcp',
        destinationPort: 443,
        bypass: true,
      }],
    },
    {
      name: 'duplicate tuple',
      tuples: [
        {
          sourceIp: '10.64.1.2',
          destinationIp: '10.80.0.20',
          protocol: 'tcp',
          destinationPort: 443,
        },
        {
          sourceIp: '10.64.1.2',
          destinationIp: '10.80.0.20',
          protocol: 'tcp',
          destinationPort: 443,
        },
      ],
    },
  ];

  for (const item of malformedTuples) {
    await context.test(item.name, async () => {
      const client = new SessionBrokerClient({
        gatewayId: 'vpn-gw-01',
        requestJson: async () => ({
          statusCode: 200,
          etag: '"st-gateway-policy-1"',
          value: fakePolicyEnvelope({ tuples: item.tuples }),
        }),
      });
      await assert.rejects(
        () => client.gatewayPolicy(),
        (error) =>
          error.code === 'INVALID_GATEWAY_POLICY_RESPONSE'
          && error.rejected,
      );
    });
  }

  const accepted = new SessionBrokerClient({
    gatewayId: 'vpn-gw-01',
    requestJson: async () => ({
      statusCode: 200,
      etag: '"st-gateway-policy-1"',
      value: fakePolicyEnvelope({
        tuples: [{
          sourceIp: '10.64.1.2',
          destinationIp: '10.80.0.20',
          protocol: 'udp',
          destinationPort: 1194,
        }],
      }),
    }),
  });
  assert.equal((await accepted.gatewayPolicy()).generation, 1);
});

test('mTLS transport sends the exact conditional header and exposes an empty 304', async () => {
  let observed;
  const requestImplementation = (options, onResponse) => {
    observed = options;
    const request = new EventEmitter();
    request.write = () => true;
    request.end = () => {
      const response = new EventEmitter();
      response.statusCode = 304;
      response.headers = {
        etag: '"st-gateway-policy-7"',
        'content-length': '0',
      };
      onResponse(response);
      queueMicrotask(() => response.emit('end'));
    };
    request.destroy = (error) => queueMicrotask(() => request.emit('error', error));
    return request;
  };
  const transport = createMtlsJsonTransport({
    baseUrl: 'https://broker.internal/api/v1/',
    serverName: 'broker.internal',
    requestTimeoutMs: 5000,
  }, {
    ca: Buffer.from('test-ca'),
    certificate: Buffer.from('test-certificate'),
    privateKey: Buffer.from('test-private-key'),
    bearerToken: `st_service_${'a'.repeat(43)}`,
  }, { requestImplementation });
  const responseValue = await transport(
    'GET',
    '/tunnel/gateway-policy',
    undefined,
    {
      ifNoneMatch: '"st-gateway-policy-7"',
      returnMetadata: true,
      acceptNotModified: true,
    },
  );
  assert.equal(observed.headers['if-none-match'], '"st-gateway-policy-7"');
  assert.deepEqual(responseValue, {
    statusCode: 304,
    etag: '"st-gateway-policy-7"',
    value: null,
  });
});
