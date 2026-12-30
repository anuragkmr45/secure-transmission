import test from 'node:test';
import assert from 'node:assert/strict';
import { BrokerError } from '../src/errors.mjs';
import { GatewayAgent } from '../src/gateway-agent.mjs';
import { emptyState, MemoryStateStore } from '../src/state-store.mjs';
import {
  IDS,
  MemoryLogger,
  MockBroker,
  MockManagement,
  MockPolicyInbox,
  MockPolicyAcknowledgement,
  NONCE_2,
  THUMBPRINT,
  THUMBPRINT_2,
  brokerUnavailable,
  connectEvent,
  createReadyAgent,
  fakeAssertion,
  fakePolicyEnvelope,
  reauthEvent,
  testConfig,
} from './helpers.mjs';

class FailingStateStore extends MemoryStateStore {
  failNextSave = false;

  async save(value) {
    if (this.failNextSave) {
      this.failNextSave = false;
      throw new Error('simulated durable state write failure');
    }
    return super.save(value);
  }
}

test('authenticated exact-generation firewall acknowledgement gates startup and CONNECT authorization', async () => {
  const context = await createReadyAgent({ acknowledgement: true });
  assert.equal(context.policyAcknowledgement.reads.length, 1);
  assert.equal(
    context.policyAcknowledgement.reads[0].generation,
    context.broker.policyGeneration,
  );
  assert.equal(context.policyAcknowledgement.reads[0].policyEpoch, 1);
  assert.match(
    context.policyAcknowledgement.reads[0].policyPayloadSha256,
    /^[a-f0-9]{64}$/u,
  );

  await context.agent.handleNotification(connectEvent());
  assert.equal(context.management.authorizations.length, 1);
  assert.ok(
    context.trace.lastIndexOf('policyAcknowledgement.read')
      < context.trace.lastIndexOf('management.authorize'),
  );
});

test('firewall acknowledgement mode rejects broker policy bindings without a signed policy epoch', async () => {
  const broker = new MockBroker(() => new Date('2026-07-23T05:00:00.000Z'));
  broker.policyEnvelope = fakePolicyEnvelope({ policyEpoch: undefined });
  await assert.rejects(
    () => createReadyAgent({ broker, acknowledgement: true }),
    /exact acknowledgement binding/u,
  );
});

test('control-plane runtime heartbeat advertises ready only from the verified firewall generation', async () => {
  const context = await createReadyAgent({
    acknowledgement: true,
    runtimeHeartbeat: true,
  });
  await context.agent.handleNotification(connectEvent());
  assert.equal(context.management.denials.at(-1).reason, 'gateway_not_ready');

  await context.agent.publishRuntimeHeartbeat();
  assert.deepEqual(context.broker.gatewayHeartbeats.at(-1), {
    reportedState: 'ready',
    acceptingNewSessions: true,
    activeSessions: 0,
    maximumSessions: 100,
    policyGeneration: 1,
    policyEpoch: 1,
    firewallGeneration: 1,
  });
  await context.agent.handleNotification(connectEvent());
  assert.equal(context.management.authorizations.length, 1);
});

test('in-flight CONNECT authorizations reserve runtime session capacity before broker redemption completes', async () => {
  const context = await createReadyAgent({
    acknowledgement: true,
    runtimeHeartbeat: true,
    runtimeMaximumSessions: 2,
    maxConcurrentAuthorizations: 2,
  });
  await context.agent.publishRuntimeHeartbeat();
  await context.agent.handleNotification(connectEvent());
  assert.equal(context.management.authorizations.length, 1);

  let releaseRedeem;
  let redeemStarted;
  const releaseRedeemPromise = new Promise((resolve) => {
    releaseRedeem = resolve;
  });
  const redeemStartedPromise = new Promise((resolve) => {
    redeemStarted = resolve;
  });
  context.broker.redeem = async (input) => {
    context.trace.push('broker.redeem');
    context.broker.redeems.push({ ...input });
    redeemStarted();
    await releaseRedeemPromise;
    context.broker.advancePolicyGeneration();
    return context.broker.session(
      input,
      '55555555-5555-4555-8555-555555555555',
    );
  };

  const secondConnect = context.agent.handleNotification(connectEvent({
    cid: 2,
    tunnelInstanceId: IDS.tunnel2,
    nonce: NONCE_2,
    assertion: fakeAssertion({ tunnelInstanceId: IDS.tunnel2 }),
    thumbprint: THUMBPRINT_2,
    externalSession: 'openvpn-session-B123456789',
  }));
  await redeemStartedPromise;

  await context.agent.publishRuntimeHeartbeat();
  assert.equal(
    context.broker.gatewayHeartbeats.at(-1).acceptingNewSessions,
    false,
  );
  assert.equal(context.broker.gatewayHeartbeats.at(-1).activeSessions, 1);

  await context.agent.handleNotification(connectEvent({
    cid: 3,
    tunnelInstanceId: '66666666-6666-4666-8666-666666666666',
    nonce: Buffer.alloc(32, 9).toString('base64url'),
    assertion: fakeAssertion({
      tunnelInstanceId: '66666666-6666-4666-8666-666666666666',
    }),
    thumbprint: 'ef'.repeat(32),
    externalSession: 'openvpn-session-C123456789',
  }));
  assert.equal(context.management.denials.at(-1).reason, 'gateway_not_ready');
  assert.equal(context.management.authorizations.length, 1);
  assert.equal(context.broker.redeems.length, 2);

  releaseRedeem();
  await secondConnect;
  assert.equal(context.management.authorizations.length, 2);
});

test('degraded firewall acknowledgement is reported to the control plane without acceptance', async () => {
  const context = await createReadyAgent({
    acknowledgement: true,
    runtimeHeartbeat: true,
  });
  context.policyAcknowledgement.status = 'degraded';
  await assert.rejects(
    () => context.agent.pollPolicyAcknowledgement(),
    (error) => error.code === 'FIREWALL_POLICY_NOT_APPLIED',
  );
  await context.agent.publishRuntimeHeartbeat();
  assert.deepEqual(context.broker.gatewayHeartbeats.at(-1), {
    reportedState: 'degraded',
    acceptingNewSessions: false,
    activeSessions: 0,
    maximumSessions: 100,
    policyGeneration: 1,
    policyEpoch: 1,
    firewallGeneration: 1,
  });
});

test('fail-closed firewall acknowledgement reports unavailable and denies admission', async () => {
  const context = await createReadyAgent({
    acknowledgement: true,
    runtimeHeartbeat: true,
  });
  context.policyAcknowledgement.status = 'failClosed';
  await assert.rejects(
    () => context.agent.pollPolicyAcknowledgement(),
    (error) => error.code === 'FIREWALL_POLICY_NOT_APPLIED',
  );

  await context.agent.publishRuntimeHeartbeat();
  assert.deepEqual(context.broker.gatewayHeartbeats.at(-1), {
    reportedState: 'unavailable',
    acceptingNewSessions: false,
    activeSessions: 0,
    maximumSessions: 100,
    policyGeneration: 1,
    policyEpoch: 1,
    firewallGeneration: 0,
  });

  await context.agent.handleNotification(connectEvent());
  assert.equal(context.management.denials.at(-1).reason, 'gateway_not_ready');
  assert.equal(context.management.authorizations.length, 0);
});

test('runtime heartbeat and admission reject a fresh acknowledgement with the wrong policy binding', async () => {
  const context = await createReadyAgent({
    acknowledgement: true,
    runtimeHeartbeat: true,
  });
  context.policyAcknowledgement.generationOverride = 0;
  await assert.rejects(
    () => context.agent.pollPolicyAcknowledgement(),
    (error) =>
      error.code === 'FIREWALL_POLICY_ACKNOWLEDGEMENT_MISMATCH',
  );

  await context.agent.publishRuntimeHeartbeat();
  assert.deepEqual(context.broker.gatewayHeartbeats.at(-1), {
    reportedState: 'unavailable',
    acceptingNewSessions: false,
    activeSessions: 0,
    maximumSessions: 100,
    policyGeneration: 1,
    policyEpoch: 1,
    firewallGeneration: 0,
  });

  await context.agent.handleNotification(connectEvent());
  assert.equal(context.management.denials.at(-1).reason, 'gateway_not_ready');
  assert.equal(context.management.authorizations.length, 0);
});

test('administrator drain stops new sessions while disable drains existing sessions', async () => {
  const context = await createReadyAgent({
    acknowledgement: true,
    runtimeHeartbeat: true,
  });
  await context.agent.publishRuntimeHeartbeat();
  await context.agent.handleNotification(connectEvent());
  assert.equal(context.management.authorizations.length, 1);

  context.broker.gatewayDesiredState = 'draining';
  await context.agent.publishRuntimeHeartbeat();
  await context.agent.handleNotification(connectEvent({
    cid: 2,
    tunnelInstanceId: IDS.tunnel2,
    assertion: fakeAssertion({ tunnelInstanceId: IDS.tunnel2 }),
  }));
  assert.equal(context.management.denials.at(-1).reason, 'gateway_not_ready');
  assert.equal(context.agent.snapshotForTest().sessions[0].phase, 'authorized');

  context.broker.gatewayDesiredState = 'disabled';
  await context.agent.publishRuntimeHeartbeat();
  assert.ok(context.management.kills.includes(1));
  assert.equal(context.agent.snapshotForTest().sessions[0].phase, 'terminating');
});

test('runtime heartbeat rejects replayed sequence, control regression, and gateway mismatch', async () => {
  const replay = await createReadyAgent({
    acknowledgement: true,
    runtimeHeartbeat: true,
  });
  await replay.agent.publishRuntimeHeartbeat();
  replay.broker.gatewayHeartbeatSequenceOverride = 1;
  await assert.rejects(
    () => replay.agent.publishRuntimeHeartbeat(),
    (error) =>
      error.code === 'INVALID_GATEWAY_RUNTIME_CONTROL_RESPONSE'
      && /replayed/u.test(error.message),
  );
  await replay.agent.handleNotification(connectEvent());
  assert.equal(replay.management.denials.at(-1).reason, 'gateway_not_ready');

  const regression = await createReadyAgent({
    acknowledgement: true,
    runtimeHeartbeat: true,
  });
  regression.broker.gatewayControlVersion = 3;
  await regression.agent.publishRuntimeHeartbeat();
  regression.broker.gatewayControlVersion = 2;
  await assert.rejects(
    () => regression.agent.publishRuntimeHeartbeat(),
    (error) =>
      error.code === 'INVALID_GATEWAY_RUNTIME_CONTROL_RESPONSE'
      && /regressed/u.test(error.message),
  );
  await regression.agent.handleNotification(connectEvent());
  assert.equal(regression.management.denials.at(-1).reason, 'gateway_not_ready');

  const mismatch = await createReadyAgent({
    acknowledgement: true,
    runtimeHeartbeat: true,
  });
  mismatch.broker.gatewayGatewayId = 'vpn-gw-02';
  await assert.rejects(
    () => mismatch.agent.publishRuntimeHeartbeat(),
    (error) =>
      error.code === 'INVALID_GATEWAY_RUNTIME_CONTROL_RESPONSE'
      && /mismatched/u.test(error.message),
  );
});

test('runtime heartbeat rejects broker accepting override when gateway reports not accepting', async () => {
  const context = await createReadyAgent({
    acknowledgement: true,
    runtimeHeartbeat: true,
    runtimeMaximumSessions: 1,
  });
  await context.agent.publishRuntimeHeartbeat();
  await context.agent.handleNotification(connectEvent());
  assert.equal(context.management.authorizations.length, 1);

  context.broker.gatewayEffectiveAcceptingOverride = true;
  await assert.rejects(
    () => context.agent.publishRuntimeHeartbeat(),
    (error) =>
      error.code === 'INVALID_GATEWAY_RUNTIME_CONTROL_RESPONSE'
      && /not accepting/u.test(error.message),
  );

  assert.equal(
    context.broker.gatewayHeartbeats.at(-1).acceptingNewSessions,
    false,
  );
  assert.ok(context.management.kills.includes(1));
  assert.equal(context.agent.snapshotForTest().sessions[0].phase, 'terminating');
  await context.agent.handleNotification(connectEvent({
    cid: 2,
    tunnelInstanceId: IDS.tunnel2,
    assertion: fakeAssertion({ tunnelInstanceId: IDS.tunnel2 }),
  }));
  assert.equal(context.management.denials.at(-1).reason, 'gateway_not_ready');
});

test('expired runtime heartbeat lease drains existing sessions and blocks reauthorization', async () => {
  const context = await createReadyAgent({
    acknowledgement: true,
    runtimeHeartbeat: true,
  });
  await context.agent.publishRuntimeHeartbeat();
  await context.agent.handleNotification(connectEvent());
  await context.agent.handleNotification({
    type: 'ESTABLISHED',
    cid: 1,
    kid: null,
    env: new Map(),
  });
  context.advance(15_001);
  await context.agent.pollRevocations();
  await context.agent.pollPolicyAcknowledgement();
  await context.agent.handleNotification(reauthEvent());
  assert.equal(context.management.denials.at(-1).reason, 'reauthentication_failed');
  assert.ok(context.management.kills.includes(1));
  assert.equal(context.agent.snapshotForTest().sessions[0].phase, 'terminating');

  const second = await createReadyAgent({
    acknowledgement: true,
    runtimeHeartbeat: true,
  });
  await second.agent.publishRuntimeHeartbeat();
  await second.agent.handleNotification(connectEvent());
  await second.agent.handleNotification({
    type: 'ESTABLISHED',
    cid: 1,
    kid: null,
    env: new Map(),
  });
  second.advance(15_001);
  await second.agent.pollRevocations();
  await second.agent.pollPolicyAcknowledgement();
  await second.agent.heartbeatTick();
  assert.ok(second.management.kills.includes(1));
  assert.equal(second.agent.snapshotForTest().sessions[0].phase, 'terminating');
  await context.agent.handleNotification(connectEvent({
    cid: 2,
    tunnelInstanceId: IDS.tunnel2,
    assertion: fakeAssertion({ tunnelInstanceId: IDS.tunnel2 }),
  }));
  assert.equal(context.management.denials.at(-1).reason, 'gateway_not_ready');
});

test('runtime heartbeat publication failure immediately drains established sessions', async () => {
  const context = await createReadyAgent({
    acknowledgement: true,
    runtimeHeartbeat: true,
  });
  await context.agent.publishRuntimeHeartbeat();
  await context.agent.handleNotification(connectEvent());
  await context.agent.handleNotification({
    type: 'ESTABLISHED',
    cid: 1,
    kid: null,
    env: new Map(),
  });

  context.broker.gatewayHeartbeatError = brokerUnavailable();
  await assert.rejects(
    () => context.agent.publishRuntimeHeartbeat(),
    /broker unavailable/u,
  );
  assert.ok(context.management.kills.includes(1));
  assert.equal(context.agent.snapshotForTest().sessions[0].phase, 'terminating');
  assert.deepEqual(context.broker.terminations.at(-1), {
    sessionId: IDS.session,
    reason: 'gateway_policy_rejected',
  });
});

test('authenticated degraded firewall status immediately removes readiness and drains sessions', async () => {
  const context = await createReadyAgent({ acknowledgement: true });
  await context.agent.handleNotification(connectEvent());
  await context.agent.handleNotification({
    type: 'ESTABLISHED',
    cid: 1,
    kid: null,
    env: new Map(),
  });

  context.policyAcknowledgement.status = 'degraded';
  await assert.rejects(
    () => context.agent.pollPolicyAcknowledgement(),
    (error) => error.code === 'FIREWALL_POLICY_NOT_APPLIED',
  );
  await context.agent.handleNotification(connectEvent({
    cid: 2,
    tunnelInstanceId: IDS.tunnel2,
    assertion: fakeAssertion({ tunnelInstanceId: IDS.tunnel2 }),
  }));
  assert.equal(context.management.denials.at(-1).reason, 'gateway_not_ready');

  context.policyAcknowledgement.status = 'applied';
  await context.agent.heartbeatTick();
  assert.ok(context.management.kills.includes(1));
});

test('stale firewall acknowledgement independently removes readiness and drains sessions', async () => {
  const context = await createReadyAgent({ acknowledgement: true });
  await context.agent.handleNotification(connectEvent());
  await context.agent.handleNotification({
    type: 'ESTABLISHED',
    cid: 1,
    kid: null,
    env: new Map(),
  });
  context.advance(1001);
  await context.agent.handleNotification(connectEvent({
    cid: 2,
    tunnelInstanceId: IDS.tunnel2,
    assertion: fakeAssertion({ tunnelInstanceId: IDS.tunnel2 }),
  }));
  assert.equal(context.management.denials.at(-1).reason, 'gateway_not_ready');
  await context.agent.heartbeatTick();
  assert.ok(context.management.kills.includes(1));
});

test('acknowledgement-enabled configuration cannot run without a verifier', () => {
  assert.throws(() => testConfig({ acknowledgement: false }), /requires authenticated firewall/u);
  const config = testConfig({ acknowledgement: true });
  assert.throws(
    () => new GatewayAgent({
      config,
      management: new MockManagement(),
      broker: new MockBroker(() => new Date('2026-07-23T05:00:00.000Z')),
      policyInbox: new MockPolicyInbox(),
      policyAcknowledgement: null,
      stateStore: new MemoryStateStore(
        emptyState(config.gatewayId, config.pool.cidr),
      ),
      logger: new MemoryLogger(),
    }),
    /must be enabled together/u,
  );

  assert.doesNotThrow(() => new GatewayAgent({
    config,
    management: new MockManagement(),
    broker: new MockBroker(() => new Date('2026-07-23T05:00:00.000Z')),
    policyInbox: new MockPolicyInbox(),
    policyAcknowledgement: new MockPolicyAcknowledgement(),
    stateStore: new MemoryStateStore(
      emptyState(config.gatewayId, config.pool.cidr),
    ),
    logger: new MemoryLogger(),
  }));
});

test('CONNECT redeems once, persists the binding, and authorizes only the allocated IP', async () => {
  const context = await createReadyAgent();
  const event = connectEvent();
  const assertion = event.env.get('password');
  await context.agent.handleNotification(event);
  assert.equal(context.broker.redeems.length, 1);
  assert.equal(context.management.authorizations.length, 1);
  assert.deepEqual(context.management.authorizations[0], {
    cid: 1,
    kid: 0,
    ip: '10.64.1.2',
    netmask: '255.255.255.0',
  });
  const snapshot = context.agent.snapshotForTest();
  assert.equal(snapshot.sessions.length, 1);
  const serialized = JSON.stringify(snapshot);
  assert.doesNotMatch(serialized, new RegExp(assertion.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&'), 'u'));
  assert.doesNotMatch(serialized, /"password"/u);
  assert.doesNotMatch(serialized, /"assertion"/u);
});

test('CONNECT with transport-assigned strongSwan VIP redeems and authorizes that exact IP', async () => {
  const context = await createReadyAgent();
  const event = {
    ...connectEvent(),
    tunnelIp: '10.64.1.25',
  };

  await context.agent.handleNotification(event);

  assert.equal(context.broker.redeems[0].tunnelIp, '10.64.1.25');
  assert.equal(context.management.authorizations[0].ip, '10.64.1.25');
  assert.equal(context.agent.snapshotForTest().sessions[0].tunnelIp, '10.64.1.25');
});

test('local replay is denied without a second broker redemption', async () => {
  const context = await createReadyAgent();
  const assertion = fakeAssertion();
  await context.agent.handleNotification(connectEvent({ cid: 1, assertion }));
  await context.agent.handleNotification(connectEvent({
    cid: 2,
    tunnelInstanceId: IDS.tunnel,
    assertion,
  }));
  assert.equal(context.broker.redeems.length, 1);
  assert.equal(context.management.authorizations.length, 1);
  assert.deepEqual(context.management.denials.at(-1), {
    cid: 2,
    kid: 0,
    reason: 'authorization_failed',
  });
});

test('broker outage always denies CONNECT and releases the provisional IP', async () => {
  const context = await createReadyAgent();
  context.broker.redeemError = brokerUnavailable();
  await context.agent.handleNotification(connectEvent());
  assert.equal(context.management.authorizations.length, 0);
  assert.equal(context.management.denials.length, 1);
  assert.equal(context.agent.snapshotForTest().sessions.length, 0);
  context.broker.redeemError = null;
  await context.agent.handleNotification(connectEvent({
    cid: 2,
    tunnelInstanceId: IDS.tunnel2,
    assertion: fakeAssertion({ tunnelInstanceId: IDS.tunnel2, padding: 'y'.repeat(80) }),
  }));
  assert.equal(context.management.authorizations[0].ip, '10.64.1.3');
});

test('wrong certificate or assertion gateway is broker-authoritative and never locally authorized', async () => {
  const context = await createReadyAgent();
  context.broker.redeem = async (input) => {
    context.broker.redeems.push(input);
    if (
      input.certificateThumbprint !== THUMBPRINT
      || input.assertion.includes(Buffer.from('"aud":"other-gateway"').toString('base64url'))
    ) {
      throw new BrokerError('TUNNEL_ASSERTION_BINDING_MISMATCH', 'rejected', {
        status: 401,
        rejected: true,
      });
    }
    return context.broker.session(input);
  };
  await context.agent.handleNotification(connectEvent({ cid: 1, thumbprint: THUMBPRINT_2 }));
  const wrongGateway = fakeAssertion({ audience: 'other-gateway', padding: '' });
  // The broker mock checks the decoded payload below, mirroring the real
  // broker's signature/audience validation.
  context.broker.redeem = async (input) => {
    context.broker.redeems.push(input);
    const payload = JSON.parse(Buffer.from(input.assertion.split('.')[1], 'base64url').toString('utf8'));
    assert.equal(input.certificateThumbprint, THUMBPRINT);
    if (payload.aud !== 'vpn-gw-01') {
      throw new BrokerError('INVALID_TUNNEL_ASSERTION', 'rejected', { status: 401, rejected: true });
    }
    return context.broker.session(input);
  };
  await context.agent.handleNotification(connectEvent({
    cid: 2,
    tunnelInstanceId: IDS.tunnel2,
    assertion: wrongGateway,
  }));
  assert.equal(context.management.authorizations.length, 0);
  assert.equal(context.management.denials.length, 2);
});

test('REAUTH only heartbeats the active binding and never redeems the password again', async () => {
  const context = await createReadyAgent();
  await context.agent.handleNotification(connectEvent());
  const reauth = reauthEvent({ password: fakeAssertion() });
  await context.agent.handleNotification(reauth);
  assert.equal(context.broker.redeems.length, 1);
  assert.equal(context.broker.heartbeats.length, 1);
  assert.equal(context.management.authorizations.length, 2);
  assert.equal(context.management.authorizations[1].kid, 1);
  assert.equal(reauth.env.size, 0);
});

test('REAUTH with the wrong certificate is denied and the existing client is killed', async () => {
  const context = await createReadyAgent();
  await context.agent.handleNotification(connectEvent());
  await context.agent.handleNotification(reauthEvent({ thumbprint: THUMBPRINT_2 }));
  assert.equal(context.broker.heartbeats.length, 0);
  assert.deepEqual(context.management.denials.at(-1), {
    cid: 1,
    kid: 1,
    reason: 'reauthentication_failed',
  });
  assert.ok(context.management.kills.includes(1));
});

test('broker heartbeat rejection during REAUTH denies and kills immediately', async () => {
  const context = await createReadyAgent();
  await context.agent.handleNotification(connectEvent());
  context.broker.heartbeatError = new BrokerError('SESSION_REVOKED', 'rejected', {
    status: 409,
    rejected: true,
  });
  await context.agent.handleNotification(reauthEvent());
  assert.equal(context.management.denials.at(-1).reason, 'reauthentication_failed');
  assert.ok(context.management.kills.includes(1));
  assert.equal(context.agent.snapshotForTest().sessions[0].phase, 'terminating');
});

test('durable revocation kills the exact local session and advances the cursor', async () => {
  const context = await createReadyAgent();
  await context.agent.handleNotification(connectEvent());
  context.broker.revocationPage = {
    items: [{
      sequence: 7,
      sessionId: IDS.session,
      tunnelIp: '10.64.1.2',
      reason: 'device_security_state_changed',
      occurredAt: context.clock().toISOString(),
    }],
    nextSequence: 7,
  };
  await context.agent.pollRevocations();
  assert.ok(context.management.kills.includes(1));
  const snapshot = context.agent.snapshotForTest();
  assert.equal(snapshot.revocationCursor, 7);
  assert.equal(snapshot.sessions[0].phase, 'terminating');
  assert.equal(snapshot.sessions[0].brokerTerminationNeeded, false);
});

test('revocation persistence failure does not advance cursor or leave local session terminating', async () => {
  const config = testConfig();
  const stateStore = new FailingStateStore(emptyState(config.gatewayId, config.pool.cidr));
  const context = await createReadyAgent({ stateStore });
  await context.agent.handleNotification(connectEvent());
  context.broker.revocationPage = {
    items: [{
      sequence: 7,
      sessionId: IDS.session,
      tunnelIp: '10.64.1.2',
      reason: 'device_security_state_changed',
      occurredAt: context.clock().toISOString(),
    }],
    nextSequence: 7,
  };
  stateStore.failNextSave = true;

  await assert.rejects(
    () => context.agent.pollRevocations(),
    /simulated durable state write failure/u,
  );

  assert.deepEqual(context.management.kills, []);
  assert.equal(context.agent.snapshotForTest().revocationCursor, 0);
  assert.equal(context.agent.snapshotForTest().sessions[0].phase, 'authorized');
  assert.equal((await stateStore.load()).revocationCursor, 0);
});

test('revocation binding mismatch kills the conflicting local session without advancing the cursor', async () => {
  const context = await createReadyAgent();
  await context.agent.handleNotification(connectEvent());
  context.broker.revocationPage = {
    items: [{
      sequence: 8,
      sessionId: IDS.session,
      tunnelIp: '10.64.1.99',
      reason: 'device_security_state_changed',
      occurredAt: context.clock().toISOString(),
    }],
    nextSequence: 8,
  };

  await assert.rejects(
    () => context.agent.pollRevocations(),
    (error) => error.code === 'REVOCATION_BINDING_MISMATCH',
  );

  assert.ok(context.management.kills.includes(1));
  assert.deepEqual(context.broker.terminations.at(-1), {
    sessionId: IDS.session,
    reason: 'gateway_policy_rejected',
  });
  const snapshot = context.agent.snapshotForTest();
  assert.equal(snapshot.revocationCursor, 0);
  assert.equal(snapshot.sessions[0].phase, 'terminating');
});

test('unknown revocation session for a locally assigned tunnel IP kills the local holder', async () => {
  const context = await createReadyAgent();
  await context.agent.handleNotification(connectEvent());
  context.broker.revocationPage = {
    items: [{
      sequence: 9,
      sessionId: '55555555-5555-4555-8555-555555555555',
      tunnelIp: '10.64.1.2',
      reason: 'device_security_state_changed',
      occurredAt: context.clock().toISOString(),
    }],
    nextSequence: 9,
  };

  await assert.rejects(
    () => context.agent.pollRevocations(),
    (error) => error.code === 'REVOCATION_BINDING_MISMATCH',
  );

  assert.ok(context.management.kills.includes(1));
  assert.deepEqual(context.broker.terminations.at(-1), {
    sessionId: IDS.session,
    reason: 'gateway_policy_rejected',
  });
  const snapshot = context.agent.snapshotForTest();
  assert.equal(snapshot.revocationCursor, 0);
  assert.equal(snapshot.sessions[0].phase, 'terminating');
});

test('wrong ADDRESS is killed and broker termination is requested', async () => {
  const context = await createReadyAgent();
  await context.agent.handleNotification(connectEvent());
  await context.agent.handleNotification({
    type: 'ADDRESS',
    cid: 1,
    address: '10.64.1.99',
    netmask: null,
    primary: true,
  });
  assert.ok(context.management.kills.includes(1));
  assert.deepEqual(context.broker.terminations.at(-1), {
    sessionId: IDS.session,
    reason: 'gateway_policy_rejected',
  });
});

test('DISCONNECT releases local state and terminates the broker session', async () => {
  const context = await createReadyAgent();
  await context.agent.handleNotification(connectEvent());
  await context.agent.handleNotification({
    type: 'ESTABLISHED',
    cid: 1,
    kid: null,
    env: new Map([['trusted_ip', '192.0.2.10']]),
  });
  await context.agent.handleNotification({
    type: 'DISCONNECT',
    cid: 1,
    kid: null,
    env: new Map([['bytes_received', '100']]),
  });
  assert.equal(context.agent.snapshotForTest().sessions.length, 0);
  assert.deepEqual(context.broker.terminations.at(-1), {
    sessionId: IDS.session,
    reason: 'client_disconnect',
  });
});

test('CONNECT is denied until both initial revocation and policy delivery succeed', async () => {
  const config = testConfig();
  const now = new Date('2026-07-23T05:00:00.000Z');
  const clock = () => new Date(now);
  const management = new MockManagement();
  const broker = new MockBroker(clock);
  const policyInbox = new MockPolicyInbox();
  const agent = new GatewayAgent({
    config,
    management,
    broker,
    policyInbox,
    policyAcknowledgement: new MockPolicyAcknowledgement(),
    stateStore: new MemoryStateStore(emptyState(config.gatewayId, config.pool.cidr)),
    logger: new MemoryLogger(),
    clock,
  });
  await agent.initialize();
  await agent.pollRevocations();
  await agent.handleNotification(connectEvent());
  assert.equal(broker.redeems.length, 0);
  assert.deepEqual(management.denials, [{ cid: 1, kid: 0, reason: 'gateway_not_ready' }]);
  await agent.pollPolicy();
  await agent.handleNotification(connectEvent({
    cid: 2,
    tunnelInstanceId: IDS.tunnel2,
    assertion: fakeAssertion({ tunnelInstanceId: IDS.tunnel2 }),
  }));
  assert.equal(management.authorizations.length, 1);
});

test('CONNECT delivers post-redemption policy before tunnel transport authorization', async () => {
  const context = await createReadyAgent();
  context.trace.length = 0;
  await context.agent.handleNotification(connectEvent());
  assert.deepEqual(context.trace, [
    'broker.redeem',
    'broker.gatewayPolicy',
    'policyInbox.write',
    'policyAcknowledgement.read',
    'management.authorize',
  ]);
});

test('CONNECT fails closed when broker mutation does not advance the signed firewall policy generation', async () => {
  const context = await createReadyAgent({ acknowledgement: true });
  context.broker.policyNotModified = true;
  context.trace.length = 0;

  await context.agent.handleNotification(connectEvent());

  assert.equal(context.management.authorizations.length, 0);
  assert.equal(context.management.denials.at(-1).reason, 'authorization_failed');
  assert.deepEqual(context.broker.terminations.at(-1), {
    sessionId: IDS.session,
    reason: 'transport_failure',
  });
  assert.ok(!context.trace.includes('management.authorize'));
  assert.equal(context.agent.snapshotForTest().sessions.length, 0);
  assert.ok(context.logger.records.some((record) =>
    record.event === 'client_authorization_denied'
    && /advanced signed firewall policy generation/u.test(
      record.fields.error.message,
    )));
});

test('an unchanged conditional policy poll refreshes readiness without rewriting the inbox', async () => {
  const context = await createReadyAgent();
  const initialWrites = context.policyInbox.writes.length;
  context.broker.policyNotModified = true;
  context.advance(121_000);
  await context.agent.pollRevocations();
  await context.agent.pollPolicy();
  assert.equal(context.policyInbox.writes.length, initialWrites);
  assert.equal(
    context.logger.records.at(-1).event,
    'gateway_policy_unchanged',
  );

  context.broker.policyNotModified = false;
  await context.agent.handleNotification(connectEvent());
  assert.equal(context.management.authorizations.length, 1);
  assert.equal(context.policyInbox.writes.length, initialWrites + 1);
});

test('post-redemption policy failure denies CONNECT and terminates the provisional broker session', async () => {
  const context = await createReadyAgent();
  context.broker.policyError = brokerUnavailable();
  await context.agent.handleNotification(connectEvent());
  assert.equal(context.management.authorizations.length, 0);
  assert.equal(context.management.denials.at(-1).reason, 'authorization_failed');
  assert.deepEqual(context.broker.terminations.at(-1), {
    sessionId: IDS.session,
    reason: 'transport_failure',
  });
  assert.equal(context.agent.snapshotForTest().sessions.length, 0);
});

test('post-redemption policy inbox write failure denies CONNECT before authorization', async () => {
  const context = await createReadyAgent();
  const initialWrites = context.policyInbox.writes.length;
  context.policyInbox.writeError = new Error('simulated policy inbox write failure');

  await context.agent.handleNotification(connectEvent());

  assert.equal(context.management.authorizations.length, 0);
  assert.equal(context.management.denials.at(-1).reason, 'authorization_failed');
  assert.equal(context.policyInbox.writes.length, initialWrites);
  assert.deepEqual(context.broker.terminations.at(-1), {
    sessionId: IDS.session,
    reason: 'transport_failure',
  });
  assert.equal(context.agent.snapshotForTest().sessions.length, 0);
});

test('matching ACK of an empty, unrelated, partial, or excessive tuple set never authorizes', async () => {
  for (const mutate of [
    () => [],
    tuples => tuples.slice(0, 2),
    tuples => tuples.map(t => ({ ...t, destinationIp: '10.88.0.42' })),
    tuples => [...tuples, { ...tuples[0], destinationPort: 444 }],
  ]) {
    const context = await createReadyAgent({ acknowledgement: true });
    const original = context.broker.redeem.bind(context.broker);
    context.broker.redeem = async input => {
      const result = await original(input);
      const current = JSON.parse(Buffer.from(context.broker.policyEnvelope.payload, 'base64url'));
      context.broker.policyEnvelope = fakePolicyEnvelope({ ...current, tuples: mutate(current.tuples) });
      return result;
    };
    await context.agent.handleNotification(connectEvent());
    assert.equal(context.management.authorizations.length, 0);
    assert.equal(context.broker.terminations.length, 1);
  }
});

test('post-redemption policy acknowledgement failure denies CONNECT before authorization', async () => {
  const context = await createReadyAgent({ acknowledgement: true });
  context.policyAcknowledgement.error = new Error('simulated acknowledgement read failure');

  await context.agent.handleNotification(connectEvent());

  assert.equal(context.management.authorizations.length, 0);
  assert.equal(context.management.denials.at(-1).reason, 'authorization_failed');
  assert.deepEqual(context.broker.terminations.at(-1), {
    sessionId: IDS.session,
    reason: 'transport_failure',
  });
  assert.equal(context.agent.snapshotForTest().sessions.length, 0);
});

test('stale revocation knowledge independently blocks CONNECT and kills active sessions', async () => {
  const context = await createReadyAgent();
  await context.agent.handleNotification(connectEvent());
  await context.agent.handleNotification({
    type: 'ESTABLISHED',
    cid: 1,
    kid: null,
    env: new Map(),
  });

  context.advance(31_000);
  await context.agent.handleNotification(connectEvent({
    cid: 2,
    tunnelInstanceId: IDS.tunnel2,
    assertion: fakeAssertion({ tunnelInstanceId: IDS.tunnel2 }),
  }));
  assert.equal(context.management.denials.at(-1).reason, 'gateway_not_ready');
  await context.agent.heartbeatTick();
  assert.ok(context.management.kills.includes(1));
  assert.equal(context.agent.snapshotForTest().sessions[0].phase, 'terminating');
});

test('stale policy delivery independently blocks CONNECT and kills active sessions', async () => {
  const context = await createReadyAgent();
  await context.agent.handleNotification(connectEvent());
  await context.agent.handleNotification({
    type: 'ESTABLISHED',
    cid: 1,
    kid: null,
    env: new Map(),
  });

  context.advance(121_000);
  await context.agent.pollRevocations();
  await context.agent.handleNotification(connectEvent({
    cid: 2,
    tunnelInstanceId: IDS.tunnel2,
    assertion: fakeAssertion({ tunnelInstanceId: IDS.tunnel2 }),
  }));
  assert.equal(context.management.denials.at(-1).reason, 'gateway_not_ready');
  await context.agent.heartbeatTick();
  assert.ok(context.management.kills.includes(1));
  assert.equal(context.agent.snapshotForTest().sessions[0].phase, 'terminating');
});

test('ESTABLISHED fails closed if authorization knowledge expires after CONNECT', async () => {
  const context = await createReadyAgent();
  await context.agent.handleNotification(connectEvent());
  assert.equal(context.management.authorizations.length, 1);

  context.advance(31_000);
  await context.agent.handleNotification({
    type: 'ESTABLISHED',
    cid: 1,
    kid: null,
    env: new Map([['trusted_ip', '192.0.2.10']]),
  });

  assert.ok(context.management.kills.includes(1));
  assert.deepEqual(context.broker.terminations.at(-1), {
    sessionId: IDS.session,
    reason: 'transport_failure',
  });
  assert.equal(context.agent.snapshotForTest().sessions[0].phase, 'terminating');
});

test('ADDRESS fails closed on a correct tunnel IP when authorization knowledge expires', async () => {
  const context = await createReadyAgent();
  await context.agent.handleNotification(connectEvent());
  await context.agent.handleNotification({
    type: 'ESTABLISHED',
    cid: 1,
    kid: null,
    env: new Map(),
  });

  context.advance(31_000);
  await context.agent.handleNotification({
    type: 'ADDRESS',
    cid: 1,
    address: '10.64.1.2',
    netmask: '255.255.255.0',
    primary: true,
  });

  assert.ok(context.management.kills.includes(1));
  assert.deepEqual(context.broker.terminations.at(-1), {
    sessionId: IDS.session,
    reason: 'transport_failure',
  });
  assert.equal(context.agent.snapshotForTest().sessions[0].phase, 'terminating');
});

test('REAUTH fails closed immediately when revocation knowledge is stale', async () => {
  const context = await createReadyAgent();
  await context.agent.handleNotification(connectEvent());
  await context.agent.handleNotification({
    type: 'ESTABLISHED',
    cid: 1,
    kid: null,
    env: new Map(),
  });
  context.advance(31_000);
  await context.agent.handleNotification(reauthEvent());
  assert.equal(context.management.denials.at(-1).reason, 'reauthentication_failed');
  assert.ok(context.management.kills.includes(1));
  assert.equal(context.broker.heartbeats.length, 0);
});

test('REAUTH fails closed immediately when policy delivery is stale', async () => {
  const context = await createReadyAgent();
  await context.agent.handleNotification(connectEvent());
  await context.agent.handleNotification({
    type: 'ESTABLISHED',
    cid: 1,
    kid: null,
    env: new Map(),
  });
  context.advance(121_000);
  await context.agent.pollRevocations();
  await context.agent.handleNotification(reauthEvent());
  assert.equal(context.management.denials.at(-1).reason, 'reauthentication_failed');
  assert.ok(context.management.kills.includes(1));
  assert.equal(context.broker.heartbeats.length, 0);
});

test('policy envelope material is absent from durable agent state and logs', async () => {
  const context = await createReadyAgent();
  const marker = 'policy-material-must-not-enter-state-or-logs';
  context.broker.policyEnvelope = {
    ...context.broker.policyEnvelope,
    payload: Buffer.from(JSON.stringify({ marker, policyEpoch: 1 }), 'utf8').toString('base64url'),
  };
  await context.agent.pollPolicy();
  const serialized = JSON.stringify({
    state: context.agent.snapshotForTest(),
    logs: context.logger.records,
  });
  assert.doesNotMatch(serialized, new RegExp(marker, 'u'));
  assert.doesNotMatch(serialized, new RegExp(context.broker.policyEnvelope.payload, 'u'));
  assert.doesNotMatch(serialized, new RegExp(context.broker.policyEnvelope.signature, 'u'));
});

test('VICI loss withdraws grants; fresh inventory is required and saved numeric IDs are never killed', async () => {
  const context = await createReadyAgent();
  await context.agent.handleNotification(connectEvent());
  await context.agent.transportLost();
  assert.equal(context.broker.terminations.length, 1);
  assert.equal(context.broker.terminations[0].reason, 'transport_failure');
  assert.equal(context.agent.snapshotForTest().sessions[0].phase, 'terminating');
  const management = new MockManagement([]);
  const restarted = new GatewayAgent({
    ...context,
    config: { ...context.config, tunnelTransport: 'strongswan-ikev2' },
    management,
  });
  await restarted.initialize();
  await assert.rejects(restarted.recoverPersistedSessions(), { code: 'VICI_INSPECTION_REQUIRED' });
  management.inventoryVerified = true;
  await restarted.recoverPersistedSessions();
  assert.deepEqual(management.kills, []);
  assert.equal(restarted.snapshotForTest().sessions.length, 0);
  assert.equal(context.broker.terminations.length, 1);
});

test('failed broker withdrawal keeps a restarted gateway closed until pending termination succeeds', async () => {
  const context = await createReadyAgent();
  await context.agent.handleNotification(connectEvent());
  const terminate = context.broker.terminate.bind(context.broker);
  context.broker.terminate = async () => { throw new Error('offline'); };
  await context.agent.transportLost();
  const restarted = new GatewayAgent({
    ...context, config: { ...context.config, tunnelTransport: 'strongswan-ikev2' },
    management: { inventoryVerified: true },
  });
  await restarted.initialize();
  await assert.rejects(restarted.recoverPersistedSessions(), { code: 'VICI_RECOVERY_INCOMPLETE' });
  assert.equal(restarted.snapshotForTest().pendingTerminations.length, 1);
  context.broker.terminate = terminate;
  await restarted.recoverPersistedSessions();
  assert.equal(restarted.snapshotForTest().pendingTerminations.length, 0);
});
