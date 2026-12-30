// Offline cross-product checks. Never launch a lab, take custody of credentials,
// or infer live traffic from a structurally valid evidence index.
import { isIPv4 } from 'node:net';
import { pathToFileURL } from 'node:url';

export const prerequisites = [
  'isolationAndRoutes', 'humanMfa', 'deviceEnrollment', 'syntheticData', 'outOfBandAccess',
  'snapshots', 'rollbackOwner', 'priorRrsetOwnership', 'originFirewall', 'clockSync', 'custodyApproval',
];
const machines = ['gatewayA', 'gatewayB', 'linuxClient', 'relay', 'authority', 'envoy', 'origin', 'originFirewall'];
const principals = ['dnsReader', 'shieldReader', 'dns01Writer', 'recordWriter'];
// Every step is a separately retained, redacted observation, not an operator checkbox.
// Enforce phase ordering; independent checks within a phase may arrive in any order.
export const phases = [
  { deny: ['baselineDirectOrigin', 'baselineVip', 'baselineRelay'] },
  { pass: ['authoritativeUdp', 'authoritativeTcp', 'routeAck', 'certificateSan', 'secretAck',
    'backendMtls', 'independentProbe', 'approvedBinding'] },
  ...['request', 'ikeConnected', 'redeem', 'policyInstalled', 'policyAck', 'relayDns', 'envoyTls13', 'erpMtls']
    .map(name => ({ pass: [name] })),
  { deny: ['wrongSni', 'wrongHost', 'rawVip', 'alternateDns', 'directOrigin', 'unrelatedApplication',
    'unauthorizedDevice', 'alternateRoute', 'ipv6Bypass'] },
  { deny: ['suspended'] },
  { pass: ['resumeFreshGrant'] },
  { pass: ['activeStream'] },
  { deny: ['revokedEstablished', 'revokedNew'] },
  { pass: ['restoreFreshGrant'] },
  { deny: ['retirementPending'] },
  { pass: ['postTtlPrimary', 'postTtlSecondary', 'postTtlVip', 'postTtlRelay'] },
  { deny: ['retired'] },
  { deny: ['tombstoneAfterRestart'] },
  { pass: ['managementRecovery'] },
];

function exact(obj, keys) {
  return obj !== null && typeof obj === 'object' && !Array.isArray(obj) &&
    Object.keys(obj).length === keys.length && keys.every(k => Object.hasOwn(obj, k));
}
function privateV4(ip) {
  if (typeof ip !== 'string' || !isIPv4(ip)) return false;
  const [a, b] = ip.split('.').map(Number);
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}
const digest = s => typeof s === 'string' && /^[a-f0-9]{64}$/u.test(s) && !/^(.)\1+$/u.test(s);
const positive = n => Number.isSafeInteger(n) && n > 0;

export function review(index, mode, now = Date.now()) {
  const fail = code => { throw new Error(code); };
  const fields = ['kind', 'run', 'machines', 'principals', 'approvals', 'validUntil', 'generation', 'ttl'];
  if (mode === 'trace') fields.push('events');
  if (!['preflight', 'trace'].includes(mode) || !exact(index, fields) ||
    index.kind !== 'secure-transmission.erp-lab.v1' || !digest(index.run) || !positive(index.generation) ||
    !positive(index.ttl) || index.ttl < 30 || index.ttl > 3600 ||
    !positive(index.validUntil) || index.validUntil <= now) fail('INVALID_OR_EXPIRED_PLAN');
  if (!exact(index.machines, machines) || !machines.every(k => privateV4(index.machines[k])) ||
    new Set(Object.values(index.machines)).size !== machines.length) fail('ISOLATION_REQUIRED');
  if (!exact(index.approvals, prerequisites) || !exact(index.principals, principals)) fail('MISSING_PREREQUISITE');
  const seen = new Set([index.run]);
  function unique(hash) {
    if (!digest(hash) || seen.has(hash)) fail('INVALID_OR_REUSED_REFERENCE');
    seen.add(hash);
  }
  Object.values(index.principals).forEach(unique);
  Object.values(index.approvals).forEach(unique);
  let count = 0;
  if (mode === 'trace') {
    const names = phases.flatMap(phase => Object.values(phase).flat());
    if (!exact(index.events, names)) fail('INCOMPLETE_TRACE');
    let prior = 0;
    for (const phase of phases) {
      const [decision, checks] = Object.entries(phase)[0];
      let last = prior;
      for (const name of checks) {
        const event = index.events[name];
        if (!exact(event, ['at', 'decision', 'run', 'generation', 'evidence', 'correlation']) ||
          event.run !== index.run || event.generation !== index.generation ||
          !digest(event.correlation) || event.decision !== decision) fail('WRONG_DECISION_OR_BINDING');
        if (!positive(event.at) || event.at <= prior || event.at > now) fail('TRACE_ORDER');
        if (name.startsWith('postTtl') && event.at - index.events.retirementPending.at < index.ttl * 1000)
          fail('TTL_NOT_ELAPSED');
        unique(event.evidence);
        last = Math.max(last, event.at);
        count++;
      }
      prior = last;
    }
    const grants = ['request', 'resumeFreshGrant', 'restoreFreshGrant'].map(k => index.events[k].correlation);
    if (new Set(grants).size !== grants.length ||
      ['redeem', 'policyInstalled', 'policyAck'].some(k => index.events[k].correlation !== grants[0])) fail('GRANT_CORRELATION');
  }
  return { result: 'INDEX_CONSISTENT', checks: count, liveProof: false, authorized: false };
}

export async function boundedInput(stream) {
  const chunks = [];
  let length = 0;
  for await (const chunk of stream) {
    length += chunk.length;
    if (length > 131072) throw new Error('INPUT_LIMIT');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    if (process.argv.length !== 3) throw new Error('MODE_REQUIRED');
    console.log(JSON.stringify(review(await boundedInput(process.stdin), process.argv[2])));
  } catch (error) {
    const code = error instanceof Error && /^[A-Z_]+$/u.test(error.message) ? error.message : 'INVALID_INPUT';
    console.error(JSON.stringify({ result: 'BLOCKED', code }));
    process.exitCode = 1;
  }
}
