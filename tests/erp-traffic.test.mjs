import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { compare, planDigest } from '../platform/vpn/scripts/assurance/compare-erp-traffic.mjs';

const hash = key => createHash('sha256').update(key).digest('hex');
function sample() {
  const settings = {
    hardwareSha256: hash('hardware'), versionsSha256: hash('versions'),
    mtu: 1400, payloadBytes: 1000, concurrency: 4, durationMs: 10000,
  };
  const plan = {
    ...settings, repeats: 2, approvedAt: 1, approvalSha256: hash('approval'),
    thresholds: {
      maximumP95AddedLatencyMs: 4, maximumPacketLossPercent: 1, minimumAggregateThroughputMbps: 7,
      maximumGatewayCpuPercent: 75, maximumFirewallApplyLatencyMs: 100, maximumRekeyTrafficInterruptionMs: 200,
      maximumRevocationLatencyMs: 300, maximumReconnectObjectiveSeconds: 2,
    },
  };
  const runs = [];
  for (const repeat of [1, 2]) for (const [i, mode] of ['direct', 'tunnel', 'tunnelEnvoy'].entries()) {
    runs.push({
      ...settings, repeat, mode, startedAt: 100 + settings.durationMs * runs.length,
      evidenceSha256: hash(mode + repeat), sent: 10000, received: 9900, cpuPercent: 30,
      latencyMs: Array.from({ length: 100 }, (_, n) => 100 - n + i),
      ...(i ? { offsetMs: {
        installRequested: 0, ackReceived: 20, lastBeforeRekey: 100, firstAfterRekey: 201,
        revoked: 5000, lastAccepted: 5020, denialConfirmed: 5040, gatewayLost: 1000, firstAcceptedOnB: 2500,
      } } : {}),
    });
  }
  return { plan, runs };
}

test('compares repeated paired runs, nearest-rank latency, loss, goodput and recovery', () => {
  const input = sample();
  const result = compare(input, planDigest(input.plan));
  assert.equal(result.result, 'WITHIN_LIMITS');
  assert.equal(result.liveProof, false);
  assert.deepEqual(result.rows[5].metrics, {
    p50Ms: 52, p95Ms: 97, p99Ms: 101, addedP95Ms: 2, cpuPercent: 30, lossPercent: 1,
    throughputMbps: 7.92, ackMs: 20, rekeyGapMs: 101, revocationMs: 20, denialConfirmedMs: 40, reconnectSeconds: 1.5,
  });
});

test('one failed trial fails the comparison, even with an early last accepted packet', () => {
  const input = sample();
  input.runs[4].offsetMs.denialConfirmed = 5400;
  input.runs[4].received = 5000;
  const result = compare(input, planDigest(input.plan));
  assert.equal(result.result, 'OUTSIDE_LIMITS');
  assert.deepEqual(result.rows[4].exceeded, [
    'maximumPacketLossPercent', 'minimumAggregateThroughputMbps', 'maximumRevocationLatencyMs',
  ]);
});

test('rejects plan edits, reused data, missing runs, incomparable conditions and invalid counters', () => {
  for (const edit of [
    p => p.plan.thresholds.maximumGatewayCpuPercent++, p => p.runs.pop(), p => p.runs[2].mode = 'tunnel',
    p => p.runs[2].mtu++, p => p.runs[3].hardwareSha256 = hash('changed'), p => p.runs[1].startedAt--,
    p => p.runs[1].evidenceSha256 = p.runs[0].evidenceSha256, p => p.runs[4].offsetMs.ackReceived = -1,
    p => p.runs[2].latencyMs.pop(), p => p.runs[1].received = 10001, p => p.runs[1].secret = 'sentinel',
    p => p.runs[0].cpuPercent = NaN, p => p.plan.thresholds.maximumGatewayCpuPercent = 'CHANGE_ME',
  ]) {
    const input = sample();
    const pinned = planDigest(input.plan);
    edit(input);
    assert.throws(() => compare(input, pinned));
  }
});
