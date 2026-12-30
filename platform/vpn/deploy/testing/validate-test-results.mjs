import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { lstat, readFile, realpath } from 'node:fs/promises';
import { isAbsolute, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isRepositoryEvidencePath } from '../../scripts/lib/external-evidence-path.mjs';
import { assessCoverage, loadCoveragePlan } from './coverage-plan.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
try {
  const options = parseOptions(process.argv.slice(2));
  if (isRepositoryEvidencePath(options['evidence-root'], root)) throw new Error('Evidence must reside outside the source tree.');
  const evidenceRoot = await realpath(options['evidence-root']);
  const definitions = JSON.parse(await readFile(new URL('./test-cases.json', import.meta.url), 'utf8'));
  const inventoryBytes = await readFile(options.machines);
  const inventory = JSON.parse(inventoryBytes.toString('utf8'));
  const report = JSON.parse(await readFile(options.results, 'utf8'));
  const errors = [];
  if (report.schemaVersion !== 1 || inventory.schemaVersion !== 1 || !['functional', 'full-ha'].includes(report.scope)
      || report.scope !== inventory.scope || !Array.isArray(report.results) || !Array.isArray(inventory.machines)) {
    throw new Error('Result and machine inventory schema/scope are invalid.');
  }
  const coverage = await loadCoveragePlan(options['coverage-plan'], inventory);
  for (const field of ['siteId', 'releaseCandidate', 'sourceRevision', 'releaseManifestSha256']) {
    if (typeof report[field] !== 'string' || !report[field].trim() || /CHANGE_ME/u.test(report[field]) || report[field] !== inventory[field]) {
      errors.push(`Invalid or inconsistent release binding: ${field}.`);
    }
  }
  if (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/iu.test(report.sourceRevision ?? '')
      || !/^[a-f0-9]{64}$/iu.test(report.releaseManifestSha256 ?? '')
      || report.machineInventorySha256 !== createHash('sha256').update(inventoryBytes).digest('hex')) {
    errors.push('Release or machine inventory digest does not match.');
  }
  if (!validTimestamp(report.startedAtUtc) || !validTimestamp(report.finishedAtUtc)
      || Date.parse(report.finishedAtUtc) < Date.parse(report.startedAtUtc)) errors.push('Run timestamps are invalid or incomplete.');
  const thresholds = report.thresholds;
  for (const field of ['concurrentSessions', 'trafficDurationMinutes', 'soakHours', 'maximumFirewallApplyLatencyMs',
    'maximumRevocationLatencyMs', 'maximumP95AddedLatencyMs', 'minimumAggregateThroughputMbps',
    'maximumReconnectSeconds', 'maximumRekeyInterruptionMs', 'rtoSeconds']) {
    if (typeof thresholds?.[field] !== 'number' || !Number.isFinite(thresholds[field]) || thresholds[field] <= 0) {
      errors.push(`Missing numeric threshold: ${field}.`);
    }
  }
  for (const field of ['maximumPacketLossPercent', 'rpoSeconds']) {
    if (typeof thresholds?.[field] !== 'number' || !Number.isFinite(thresholds[field]) || thresholds[field] < 0) {
      errors.push(`Missing nonnegative numeric threshold: ${field}.`);
    }
  }
  if (thresholds?.concurrentSessions < 300 || thresholds?.trafficDurationMinutes < 60
      || thresholds?.soakHours < 24 || thresholds?.maximumPacketLossPercent > 100
      || thresholds?.maximumFirewallApplyLatencyMs > 5000 || thresholds?.maximumRevocationLatencyMs > 5000) {
    errors.push('Acceptance thresholds are below the checked-in session/duration/soak/security-latency baseline.');
  }
  const endpoints = inventory.machines.filter((machine) => machine.role === 'endpoint');
  const endpointPlatforms = new Set(endpoints.map((machine) => machine.platform));
  if (!['windows', 'macos', 'linux'].every((platform) => endpointPlatforms.has(platform))) errors.push('All three endpoint platforms require targets.');
  if (new Set(inventory.machines.map((machine) => machine.targetId)).size !== inventory.machines.length) errors.push('Machine target IDs must be unique.');
  if (report.scope === 'full-ha') {
    for (const [role, minimum] of [['control-plane', 3], ['control-workload', 3], ['gateway-firewall', 4]]) {
      const targets = inventory.machines.filter((machine) => machine.role === role);
      if (targets.length < minimum || new Set(targets.map((machine) => machine.failureDomain)).size < 3) {
        errors.push(`Full HA requires at least ${minimum} ${role} nodes across three declared failure domains.`);
      }
    }
    if (endpoints.filter((machine) => machine.platform === 'windows').length < 3) {
      errors.push('Full acceptance requires at least three representative Windows target PCs.');
    }
  }
  const expected = new Set();
  for (const test of definitions.cases.filter((test) => test.scope === 'both' || test.scope === report.scope)) {
    const targets = test.platforms.includes('environment') ? ['environment']
      : endpoints.filter((machine) => test.platforms.includes(machine.platform)).map((machine) => machine.targetId);
    for (const targetId of targets) expected.add(`${test.id}/${targetId}`);
  }
  const seen = new Set();
  const passedCases = new Set();
  const counts = Object.create(null);
  for (const result of report.results) {
    const errorsBefore = errors.length;
    const key = `${result?.caseId}/${result?.targetId}`;
    if (!expected.has(key) || seen.has(key)) { errors.push(`Unknown or duplicate result: ${key}.`); continue; }
    seen.add(key);
    counts[result.result] = (counts[result.result] ?? 0) + 1;
    if (result.result === 'NOT_APPLICABLE') {
      const approval = result.notApplicableApproval;
      if (!approval || typeof approval.approver !== 'string' || !approval.approver.trim()
          || typeof approval.reason !== 'string' || !approval.reason.trim() || !validTimestamp(approval.approvedAtUtc)
          || !Array.isArray(result.evidence) || result.evidence.length === 0) {
        errors.push(`Missing signed scope disposition evidence: ${key}.`);
      }
    } else if (result.result !== 'PASS') errors.push(`Required case is not passed: ${key} (${result.result}).`);
    if (!validTimestamp(result.executedAtUtc) || typeof result.tester !== 'string' || !result.tester.trim()
        || typeof result.actualOutcome !== 'string' || !result.actualOutcome.trim()) errors.push(`Missing execution record: ${key}.`);
    if (!Array.isArray(result.evidence) || result.evidence.length === 0) { errors.push(`Missing evidence: ${key}.`); continue; }
    for (const entry of result.evidence) await checkEvidence(entry, evidenceRoot, key, errors);
    if (errors.length === errorsBefore) passedCases.add(key);
  }
  for (const key of expected) if (!seen.has(key)) errors.push(`Missing required result: ${key}.`);
  const coverageResult = assessCoverage(coverage, report.coverage, definitions, report.scope, passedCases);
  errors.push(...coverageResult.errors);
  for (const { context, entry } of coverageResult.evidence) await checkEvidence(entry, evidenceRoot, context, errors);
  if (errors.length && coverageResult.summary.mode === 'broad') {
    coverageResult.summary.broadCoverageAccepted = false;
    coverageResult.summary.requiredCoverageComplete = false;
    coverageResult.summary.allPlannedRowsPassed = false;
    coverageResult.summary.claim = 'Broad coverage is incomplete; failing checks or evidence remain unaccepted.';
  }
  const payload = {
    kind: 'secure-transmission.tester-result-completeness.v1',
    result: errors.length ? 'fail' : 'pass', scope: report.scope, expectedRows: expected.size, counts,
    coverage: coverageResult.summary, errors,
    proofBoundary: 'Checks result completeness, release/inventory binding and file hashes only. It does not prove test execution, validate signers or approve production readiness.',
  };
  process[errors.length ? 'stderr' : 'stdout'].write(`${JSON.stringify(payload, null, 2)}\n`);
  process.exitCode = errors.length ? 1 : 0;
} catch (error) {
  process.stderr.write(`${JSON.stringify({ result: 'fail', error: error.message })}\n`);
  process.exitCode = 1;
}

async function checkEvidence(entry, evidenceRoot, context, errors) {
  try {
    if (!entry || typeof entry.path !== 'string' || isAbsolute(entry.path) || entry.path.split(/[\\/]/u).some((part) => part === '..')
        || !/^[a-f0-9]{64}$/iu.test(entry.sha256 ?? '')) throw new Error('Unsafe evidence path or invalid digest');
    const path = resolve(evidenceRoot, entry.path);
    const canonical = await realpath(path);
    const fromRoot = relative(evidenceRoot, canonical);
    if (isAbsolute(fromRoot) || fromRoot === '..' || fromRoot.startsWith(`..${sep}`)) throw new Error('Evidence escapes its root');
    const info = await lstat(path);
    if (!info.isFile() || info.isSymbolicLink()) throw new Error('Evidence must be a regular file');
    const hash = createHash('sha256');
    for await (const chunk of createReadStream(path)) hash.update(chunk);
    if (hash.digest('hex') !== entry.sha256.toLowerCase()) throw new Error('Evidence hash mismatch');
  } catch (error) { errors.push(`Evidence failure for ${context}: ${error.message}.`); }
}

function validTimestamp(value) {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(value)
    && Number.isFinite(Date.parse(value)) && Date.parse(value) <= Date.now()
    && new Date(value).toISOString().replace('.000Z', 'Z') === value.replace('.000Z', 'Z');
}

function parseOptions(args) {
  const options = {};
  for (let index = 0; index < args.length; index += 2) {
    const name = args[index]?.slice(2);
    if (!args[index]?.startsWith('--') || !['machines', 'results', 'evidence-root', 'coverage-plan'].includes(name)
        || !args[index + 1] || options[name]) throw new Error('Usage: --machines FILE --results FILE --evidence-root EXTERNAL_DIRECTORY [--coverage-plan FILE]');
    options[name] = args[index + 1];
  }
  if (!['machines', 'results', 'evidence-root'].every((name) => options[name])) throw new Error('Missing results validation argument.');
  return options;
}
