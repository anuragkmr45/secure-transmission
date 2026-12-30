import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { boundedInput } from './review-erp-lab.mjs';

const modes = ['direct', 'tunnel', 'tunnelEnvoy'];
const limits = {
  addedP95Ms: 'maximumP95AddedLatencyMs',
  lossPercent: 'maximumPacketLossPercent',
  throughputMbps: 'minimumAggregateThroughputMbps',
  cpuPercent: 'maximumGatewayCpuPercent',
  ackMs: 'maximumFirewallApplyLatencyMs',
  rekeyGapMs: 'maximumRekeyTrafficInterruptionMs',
  revocationMs: 'maximumRevocationLatencyMs',
  reconnectSeconds: 'maximumReconnectObjectiveSeconds',
};
const digest = s => typeof s === 'string' && /^[a-f0-9]{64}$/u.test(s) && !/^(.)\1+$/u.test(s);
const natural = n => Number.isSafeInteger(n) && n > 0;
const metric = n => Number.isFinite(n) && n >= 0;
function requireField(ok, code) {
  if (!ok) throw new Error(code);
}
function exact(obj, keys) {
  requireField(obj && typeof obj === 'object' && !Array.isArray(obj) &&
    Object.keys(obj).length === keys.length && keys.every(k => Object.hasOwn(obj, k)), 'INVALID_SHAPE');
}
const dimensions = ['hardwareSha256', 'versionsSha256', 'mtu', 'payloadBytes', 'concurrency', 'durationMs'];
const planKeys = ['approvedAt', 'approvalSha256', 'repeats', ...dimensions, 'thresholds'];

// Retain this digest with the reviewed plan *before* the first measurement.
export function planDigest(plan) {
  exact(plan, planKeys);
  exact(plan.thresholds, Object.values(limits));
  requireField(natural(plan.approvedAt) && digest(plan.approvalSha256) &&
    digest(plan.hardwareSha256) && digest(plan.versionsSha256) &&
    dimensions.slice(2).every(key => natural(plan[key])) &&
    natural(plan.repeats) && plan.repeats >= 2 && plan.repeats <= 100, 'INVALID_PLAN');
  for (const key of Object.values(limits)) {
    const n = plan.thresholds[key];
    requireField(metric(n) && (n > 0 || key === limits.lossPercent) &&
      (!key.endsWith('Percent') || n <= 100), 'INVALID_THRESHOLD');
  }
  const normalized = [...planKeys.slice(0, -1).map(k => plan[k]), Object.values(limits).map(k => plan.thresholds[k])];
  return createHash('sha256').update(JSON.stringify(normalized)).digest('hex');
}

const timings = ['installRequested', 'ackReceived', 'lastBeforeRekey', 'firstAfterRekey', 'revoked',
  'lastAccepted', 'denialConfirmed', 'gatewayLost', 'firstAcceptedOnB'];
function summarize(row, plan, now) {
  const viaVpn = row.mode !== 'direct';
  exact(row, ['mode', 'repeat', 'startedAt', 'evidenceSha256', ...dimensions, 'sent', 'received',
    'cpuPercent', 'latencyMs', ...(viaVpn ? ['offsetMs'] : [])]);
  requireField(dimensions.every(k => row[k] === plan[k]), 'INCOMPARABLE_RUN');
  requireField(natural(row.startedAt) && row.startedAt > plan.approvedAt &&
    row.startedAt + plan.durationMs <= now, 'UNAPPROVED_WINDOW');
  requireField(natural(row.sent) && natural(row.received) && row.received <= row.sent &&
    metric(row.cpuPercent) && row.cpuPercent <= 100 && Array.isArray(row.latencyMs) &&
    row.latencyMs.length >= 2 && row.latencyMs.length <= row.received &&
    row.latencyMs.every(metric), 'INVALID_MEASUREMENT');
  const samples = [...row.latencyMs].sort((a, b) => a - b);
  const percentile = p => samples[Math.ceil(p * samples.length / 100) - 1];
  const result = {
    p50Ms: percentile(50), p95Ms: percentile(95), p99Ms: percentile(99),
    lossPercent: 100 * (row.sent - row.received) / row.sent,
    throughputMbps: row.received * plan.payloadBytes * 8 / (plan.durationMs * 1000),
    cpuPercent: row.cpuPercent,
  };
  if (viaVpn) {
    const t = row.offsetMs;
    exact(t, timings);
    requireField(timings.every(k => metric(t[k]) && t[k] <= plan.durationMs) &&
      t.ackReceived >= t.installRequested && t.firstAfterRekey >= t.lastBeforeRekey &&
      t.firstAcceptedOnB >= t.gatewayLost && t.denialConfirmed >= Math.max(t.revoked, t.lastAccepted),
    'INVALID_TIMELINE');
    Object.assign(result, {
      ackMs: t.ackReceived - t.installRequested,
      rekeyGapMs: t.firstAfterRekey - t.lastBeforeRekey,
      revocationMs: Math.max(0, t.lastAccepted - t.revoked),
      denialConfirmedMs: t.denialConfirmed - t.revoked,
      reconnectSeconds: (t.firstAcceptedOnB - t.gatewayLost) / 1000,
    });
  }
  return result;
}

export function compare(input, pinnedPlan, now = Date.now()) {
  exact(input, ['plan', 'runs']);
  const { plan, runs } = input;
  requireField(planDigest(plan) === pinnedPlan, 'PLAN_CHANGED');
  requireField(Array.isArray(runs) && runs.length === plan.repeats * modes.length, 'MISSING_RUN');
  const seen = new Set();
  const rows = [];
  let end = 0;
  for (let repeat = 1; repeat <= plan.repeats; repeat++) {
    let baseline;
    let sampleCount;
    for (const mode of modes) {
      const run = runs[rows.length];
      requireField(run?.mode === mode && run.repeat === repeat && digest(run.evidenceSha256) &&
        !seen.has(run.evidenceSha256) && run.startedAt >= end, 'INVALID_RUN_SEQUENCE');
      seen.add(run.evidenceSha256);
      const metrics = summarize(run, plan, now);
      end = run.startedAt + plan.durationMs;
      sampleCount ??= run.latencyMs.length;
      requireField(sampleCount === run.latencyMs.length, 'INCOMPARABLE_SAMPLING');
      const exceeded = [];
      if (mode === 'direct') baseline = metrics.p95Ms;
      else {
        metrics.addedP95Ms = metrics.p95Ms - baseline;
        for (const [key, limit] of Object.entries(limits)) {
          const threshold = plan.thresholds[limit];
          const value = key === 'revocationMs' ? metrics.denialConfirmedMs : metrics[key];
          if (key === 'throughputMbps' ? value < threshold : value > threshold) exceeded.push(limit);
        }
      }
      rows.push({ repeat, mode, metrics, exceeded });
    }
  }
  return { result: rows.some(r => r.exceeded.length) ? 'OUTSIDE_LIMITS' : 'WITHIN_LIMITS', liveProof: false, rows };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const input = await boundedInput(process.stdin);
    if (process.argv[2] === 'plan' && process.argv.length === 3) console.log(planDigest(input));
    else {
      requireField(process.argv[2] === 'compare' && process.argv.length === 4, 'MODE_REQUIRED');
      const report = compare(input, process.argv[3]);
      console.log(JSON.stringify(report));
      if (report.result !== 'WITHIN_LIMITS') process.exitCode = 1;
    }
  } catch {
    console.error('BLOCKED: invalid measurement index or unmatched plan');
    process.exitCode = 1;
  }
}
