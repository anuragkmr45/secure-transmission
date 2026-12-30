#!/usr/bin/env node
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import {
  MockBroker,
  THUMBPRINT,
  connectEvent,
  createReadyAgent,
  fakeAssertion,
} from '../../gateway-agent/test/helpers.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');

function readInteger(name, fallback, minimum, maximum) {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new Error(`${name} must be an integer between ${minimum} and ${maximum}`);
  }
  return value;
}

function deterministicUuid(counter, firstGroup) {
  const hex = counter.toString(16).padStart(12, '0');
  return `${firstGroup}-${hex.slice(0, 4)}-4${hex.slice(4, 7)}-8${hex.slice(7, 10)}-${hex}`;
}

class MultiSessionBroker extends MockBroker {
  session(input) {
    const now = this.clock();
    const index = this.redeems.length;
    return {
      sessionId: deterministicUuid(index, 'aaaaaaaa'),
      deviceId: input.deviceId,
      certificateThumbprint: input.certificateThumbprint,
      tunnelInstanceId: input.tunnelInstanceId,
      tunnelIp: input.tunnelIp,
      gatewayId: 'vpn-gw-01',
      authorizationExpiresAt: new Date(now.getTime() + 8 * 60 * 60 * 1000).toISOString(),
      leaseExpiresAt: new Date(now.getTime() + 180_000).toISOString(),
    };
  }
}

const targetSessions = readInteger('GATEWAY_REVOCATION_LATENCY_SESSIONS', 200, 1, 1000);
const thresholdMs = readInteger('GATEWAY_REVOCATION_LATENCY_THRESHOLD_MS', 5000, 1, 60_000);
const outputPath =
  process.env.GATEWAY_REVOCATION_LATENCY_EVIDENCE_FILE
  ?? resolve(
    root,
    'gateway-agent',
    'test-evidence',
    `gateway-revocation-latency-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );

const now = new Date('2026-07-23T05:00:00.000Z');
const broker = new MultiSessionBroker(() => now);
const context = await createReadyAgent({
  broker,
  now,
  poolCidr: targetSessions > 240 ? '10.64.0.0/23' : '10.64.1.0/24',
  serverIp: targetSessions > 240 ? '10.64.0.1' : '10.64.1.1',
});

for (let index = 1; index <= targetSessions; index += 1) {
  const tunnelInstanceId = deterministicUuid(index, 'bbbbbbbb');
  await context.agent.handleNotification(connectEvent({
    cid: index,
    tunnelInstanceId,
    assertion: fakeAssertion({ tunnelInstanceId }),
    thumbprint: THUMBPRINT,
    externalSession: `ike-sa-${index.toString().padStart(4, '0')}`,
  }));
}

const established = context.agent.snapshotForTest().sessions;
if (established.length !== targetSessions) {
  throw new Error(`Expected ${targetSessions} local sessions, found ${established.length}`);
}

context.broker.revocationPage = {
  items: established.map((session, index) => ({
    sequence: index + 1,
    sessionId: session.brokerSessionId,
    tunnelIp: session.tunnelIp,
    reason: 'application_policy_removed',
    occurredAt: now.toISOString(),
  })),
  nextSequence: established.length,
};

const beforePolicyFetches = context.broker.policyFetches;
const started = performance.now();
await context.agent.pollRevocations();
const durationMs = performance.now() - started;
const snapshot = context.agent.snapshotForTest();
const killedCids = new Set(context.management.kills);
const terminatingSessions = snapshot.sessions.filter((session) => session.phase === 'terminating');
const danglingRevokedSessions = terminatingSessions.filter((session) => session.brokerTerminationNeeded);

const result = {
  kind: 'secure-transmission.gateway-revocation-latency-result.v1',
  generated_at_utc: new Date().toISOString(),
  target_sessions: targetSessions,
  threshold_ms: thresholdMs,
  duration_ms: Number(durationMs.toFixed(3)),
  killed_sessions: killedCids.size,
  terminating_sessions: terminatingSessions.length,
  pending_broker_termination_after_revocation: danglingRevokedSessions.length,
  revocation_cursor: snapshot.revocationCursor,
  policy_refreshes_after_revocation: context.broker.policyFetches - beforePolicyFetches,
  pool_cidr: context.config.pool.cidr,
  pool_netmask: context.config.pool.netmask,
  result:
    durationMs <= thresholdMs
    && killedCids.size === targetSessions
    && terminatingSessions.length === targetSessions
    && danglingRevokedSessions.length === 0
    && snapshot.revocationCursor === targetSessions
      ? 'pass'
      : 'fail',
  proof_boundary:
    'In-memory gateway-agent revocation path evidence. This does not replace target strongSwan VICI, firewall apply, conntrack, XFRM state, NIC, or production 300-client packet-path evidence.',
};

await mkdir(dirname(outputPath), { recursive: true });
await writeFile(outputPath, `${JSON.stringify(result, null, 2)}\n`, 'utf8');
console.log(JSON.stringify({ ...result, evidence_file: outputPath }));

if (result.result !== 'pass') {
  process.exitCode = 1;
}
