import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { review, phases, prerequisites } from '../platform/vpn/scripts/assurance/review-erp-lab.mjs';

const hash = key => createHash('sha256').update(key).digest('hex');
const now = 2_000_000;
const refs = keys => Object.fromEntries(keys.map(k => [k, hash(k)]));
function fixture() {
  const plan = {
    kind: 'secure-transmission.erp-lab.v1', run: hash('run'), validUntil: now + 1,
    machines: { gatewayA: '10.1.1.1', gatewayB: '10.1.1.2', linuxClient: '10.1.1.3', relay: '10.1.1.4',
      authority: '10.1.1.5', envoy: '10.1.1.6', origin: '10.1.1.7', originFirewall: '10.1.1.8' },
    principals: refs(['dnsReader', 'shieldReader', 'dns01Writer', 'recordWriter']),
    approvals: refs(prerequisites), generation: 5, ttl: 60, events: {},
  };
  let at = 1;
  for (const phase of phases) {
    const [decision, names] = Object.entries(phase)[0];
    for (const name of names) plan.events[name] = {
      decision, at, run: plan.run, generation: 5, evidence: hash(name),
      correlation: hash(name.endsWith('FreshGrant') ? name + '-grant' : 'first-grant'),
    };
    at += 61000;
  }
  return plan;
}

test('no ERP report grants operational authority, even if consistent', () => {
  const plan = fixture();
  const { events, ...preflight } = plan;
  assert.equal(review(preflight, 'preflight', now).authorized, false);
  assert.deepEqual(review(plan, 'trace', now), {
    result: 'INDEX_CONSISTENT', checks: Object.keys(events).length, liveProof: false, authorized: false,
  });
});

test('expired, collocated, incomplete, out-of-order or conflicting evidence blocks review', () => {
  for (const edit of [
    p => p.validUntil = now, p => p.machines.gatewayB = p.machines.gatewayA,
    p => p.machines.origin = '1.1.1.1', p => delete p.approvals.rollbackOwner,
    p => p.principals.recordWriter = p.principals.dnsReader, p => delete p.events.secretAck,
    p => p.events.directOrigin.decision = 'pass', p => p.events.redeem.generation++,
    p => p.events.policyAck.at = p.events.policyInstalled.at, p => p.events.redeem.correlation = hash('other'),
    p => p.events.postTtlVip.at = p.events.retirementPending.at + 1,
    p => p.events.restoreFreshGrant.correlation = p.events.request.correlation,
    p => p.events.tombstoneAfterRestart.evidence = p.events.retired.evidence,
  ]) {
    const plan = fixture();
    edit(plan);
    assert.throws(() => review(plan, 'trace', now));
  }
});

test('malformed private evidence cannot escape through command output', () => {
  for (const input of ['PRIVATE_SENTINEL', 'x'.repeat(131073)]) {
    const result = spawnSync(process.execPath, ['platform/vpn/scripts/assurance/review-erp-lab.mjs', 'trace'], { input, encoding: 'utf8' });
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, /^\{"result":"BLOCKED","code":"(INVALID_INPUT|INPUT_LIMIT)"\}\n$/u);
  }
});
