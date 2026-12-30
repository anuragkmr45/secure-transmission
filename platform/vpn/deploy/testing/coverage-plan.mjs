import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';

const identifier = /^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$/u;
const sha256 = /^[a-f0-9]{64}$/iu;
const text = (value) => typeof value === 'string' && value.trim().length > 0 && value.length <= 256 && !/CHANGE_ME/u.test(value);
const timestamp = (value) => typeof value === 'string' && Number.isFinite(Date.parse(value)) && Date.parse(value) <= Date.now()
  && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(value)
  && new Date(value).toISOString().replace('.000Z', 'Z') === value.replace('.000Z', 'Z');
const approval = (value) => value && text(value.approver) && timestamp(value.approvedAtUtc)
  && Array.isArray(value.evidence) && value.evidence.length > 0
  && value.evidence.every((entry) => entry && text(entry.path) && sha256.test(entry.sha256 ?? ''));

export async function loadCoveragePlan(path, inventory) {
  const mode = inventory.coverageMode ?? 'subset';
  if (!['subset', 'broad'].includes(mode)) throw new Error('coverageMode must be subset or broad.');
  if (mode === 'subset') {
    if (path) throw new Error('A bound coverage plan requires coverageMode=broad; keep the initial small-lab run explicitly subset.');
    return { mode, plan: null, planSha256: null, assignments: new Map() };
  }
  if (!path) throw new Error('Broad coverage requires --coverage-plan with the complete approved OS/profile plan.');
  const bytes = await readFile(path);
  if (bytes.length > 4 * 1024 * 1024) throw new Error('Coverage plan exceeds its size limit.');
  const plan = JSON.parse(bytes.toString('utf8'));
  if (!plan || plan.schemaVersion !== 1 || !identifier.test(plan.planId ?? '') || !approval(plan.approval)
      || !Array.isArray(plan.rows) || plan.rows.length === 0 || plan.rows.length > 500
      || !sha256.test(plan.matrixDocumentSha256 ?? '') || !sha256.test(plan.baselineCatalogSha256 ?? '')) {
    throw new Error('Coverage plan schema, approval, matrix/catalog digests or rows are invalid.');
  }
  const matrix = await readFile(new URL('./OS-COMPATIBILITY-MATRIX.md', import.meta.url));
  if (createHash('sha256').update(matrix).digest('hex') !== plan.matrixDocumentSha256.toLowerCase()) {
    throw new Error('Coverage plan must bind the exact released OS-COMPATIBILITY-MATRIX.md digest.');
  }
  const catalogBytes = await readFile(new URL('./coverage-catalog.json', import.meta.url));
  if (createHash('sha256').update(catalogBytes).digest('hex') !== plan.baselineCatalogSha256.toLowerCase()) {
    throw new Error('Coverage plan must bind the exact released baseline coverage catalog digest.');
  }
  const catalog = JSON.parse(catalogBytes.toString('utf8'));
  const rows = new Map();
  for (const row of plan.rows) {
    if (!row || !identifier.test(row.coverageId ?? '') || rows.has(row.coverageId)
        || !['windows', 'macos', 'linux'].includes(row.platform) || !text(row.osFamily) || !text(row.osRelease) || !text(row.releaseFamily)
        || !['x64', 'arm64'].includes(row.architecture) || !text(row.profile) || typeof row.required !== 'boolean'
        || !['mainstream', 'extended'].includes(row.tier) || !text(row.supportedHardware)
        || !Array.isArray(row.hardwareExclusions) || !row.hardwareExclusions.every(text)) {
      throw new Error('Every coverage row needs a unique ID, exact OS family/release/architecture/profile and explicit hardware scope.');
    }
    if (!row.required && (!row.disposition || !['DEFERRED', 'EXCLUDED'].includes(row.disposition.result)
        || !text(row.disposition.reason) || !approval(row.disposition))) {
      throw new Error(`Optional/excluded row ${row.coverageId} requires an explicit approved disposition with evidence.`);
    }
    if (row.required && row.disposition) throw new Error(`Required row ${row.coverageId} cannot carry a skip disposition.`);
    rows.set(row.coverageId, row);
  }
  for (const baseline of catalog.rows) {
    const planned = rows.get(baseline.coverageId);
    if (!planned) throw new Error(`Missing baseline coverage row ${baseline.coverageId}; retain it with an approved disposition when unavailable.`);
    for (const field of ['platform', 'osFamily', 'releaseFamily', 'architecture', 'profile', 'tier']) {
      if (planned[field] !== baseline[field]) throw new Error(`Baseline coverage row ${baseline.coverageId} changed ${field}.`);
    }
  }
  for (const platform of ['windows', 'macos', 'linux']) {
    if (![...rows.values()].some((row) => row.platform === platform && row.required)) {
      throw new Error(`Broad coverage requires at least one required ${platform} row; an all-optional plan cannot be accepted.`);
    }
  }
  const assignments = new Map([...rows.keys()].map((id) => [id, []]));
  for (const machine of inventory.machines.filter((entry) => entry.role === 'endpoint')) {
    const row = rows.get(machine.coverageId);
    if (!row) throw new Error(`Endpoint ${machine.targetId} must reference a row in the approved coverage plan.`);
    for (const field of ['platform', 'osFamily', 'osRelease', 'architecture', 'profile']) {
      if (machine[field] !== row[field]) throw new Error(`Endpoint ${machine.targetId} does not match coverage row ${row.coverageId}: ${field}.`);
    }
    if (!sha256.test(machine.imageSha256 ?? '') || !['osVersion', 'kernelVersion', 'runtimeVersion', 'runtimeProfile', 'hardwareModel'].every((field) => text(machine[field]))) {
      throw new Error(`Endpoint ${machine.targetId} needs frozen image, exact OS/kernel/runtime and hardware inventory.`);
    }
    assignments.get(row.coverageId).push(machine.targetId);
  }
  return { mode, plan, planSha256: createHash('sha256').update(bytes).digest('hex'), assignments };
}

export function initialCoverageReport(coverage) {
  if (coverage.mode === 'subset') return { mode: 'subset', claim: 'Small-lab subset only; broad OS coverage is unproven.' };
  return {
    mode: 'broad', planId: coverage.plan.planId, planSha256: coverage.planSha256,
    matrixDocumentSha256: coverage.plan.matrixDocumentSha256,
    baselineCatalogSha256: coverage.plan.baselineCatalogSha256,
    rows: coverage.plan.rows.map((row) => ({ coverageId: row.coverageId,
      targetIds: coverage.assignments.get(row.coverageId), result: 'NOT_RUN', executedAtUtc: null,
      tester: null, actualOutcome: '', evidence: [] })),
  };
}

export function assessCoverage(coverage, record, definitions, scope, passedCases) {
  if (coverage.mode === 'subset') {
    const errors = record?.mode && record.mode !== 'subset' ? ['A subset machine inventory cannot claim broad coverage.'] : [];
    return { errors, evidence: [], summary: { mode: 'subset', broadCoverageAccepted: false,
      allPlannedRowsPassed: false, claim: 'Subset testing only; no broad operating-system support claim.' } };
  }
  const errors = []; const evidence = []; const seen = new Set();
  if (!record || record.mode !== 'broad' || record.planId !== coverage.plan.planId
      || record.planSha256 !== coverage.planSha256 || record.matrixDocumentSha256 !== coverage.plan.matrixDocumentSha256
      || record.baselineCatalogSha256 !== coverage.plan.baselineCatalogSha256
      || !Array.isArray(record.rows)) {
    return { errors: ['Broad results must bind the exact approved coverage plan and matrix document.'], evidence, summary: { mode: 'broad', broadCoverageAccepted: false } };
  }
  const byId = new Map(coverage.plan.rows.map((row) => [row.coverageId, row]));
  const counts = { planned: byId.size, required: coverage.plan.rows.filter((row) => row.required).length,
    passed: 0, deferred: 0, excluded: 0, blocked: 0, notRun: 0, unassigned: 0 };
  for (const entry of coverage.plan.approval.evidence) evidence.push({ context: 'coverage plan approval', entry });
  for (const result of record.rows) {
    const row = byId.get(result?.coverageId);
    if (!row || seen.has(result.coverageId)) { errors.push('Coverage results contain an unknown or duplicate row.'); continue; }
    seen.add(row.coverageId);
    const targetIds = coverage.assignments.get(row.coverageId);
    if (!Array.isArray(result.targetIds) || JSON.stringify([...result.targetIds].sort()) !== JSON.stringify([...targetIds].sort())) {
      errors.push(`Coverage target binding changed for ${row.coverageId}.`);
    }
    if (targetIds.length === 0) counts.unassigned++;
    if (result.result === 'PASS') {
      counts.passed++;
      if (targetIds.length === 0) errors.push(`Coverage row ${row.coverageId} cannot pass without a matching target.`);
      if (!timestamp(result.executedAtUtc) || !text(result.tester) || !text(result.actualOutcome)
          || !Array.isArray(result.evidence) || result.evidence.length === 0) errors.push(`Coverage execution/evidence is incomplete for ${row.coverageId}.`);
      for (const targetId of targetIds) {
        for (const test of definitions.cases.filter((test) => (test.scope === 'both' || test.scope === scope)
          && test.platforms.includes(row.platform))) {
          if (!passedCases.has(`${test.id}/${targetId}`)) errors.push(`Coverage row ${row.coverageId} lacks passing target case ${test.id}/${targetId}.`);
        }
      }
      for (const entry of Array.isArray(result.evidence) ? result.evidence : []) evidence.push({ context: `coverage ${row.coverageId}`, entry });
    } else if (!row.required && result.result === row.disposition.result) {
      counts[result.result === 'DEFERRED' ? 'deferred' : 'excluded']++;
      if (!text(result.actualOutcome)) errors.push(`Approved disposition must be acknowledged in results: ${row.coverageId}.`);
      for (const entry of row.disposition.evidence) evidence.push({ context: `coverage disposition ${row.coverageId}`, entry });
    } else {
      if (result.result === 'BLOCKED') counts.blocked++; else counts.notRun++;
      errors.push(`Coverage row ${row.coverageId} remains ${result.result ?? 'NOT_RUN'}; it is not accepted.`);
    }
  }
  for (const row of coverage.plan.rows) if (!seen.has(row.coverageId)) errors.push(`Missing planned coverage result: ${row.coverageId}.`);
  const requiredCoverageComplete = errors.length === 0;
  const allPlannedRowsPassed = requiredCoverageComplete && counts.passed === counts.planned;
  return { errors, evidence, summary: { mode: 'broad', planId: coverage.plan.planId,
    ...counts, requiredCoverageComplete, allPlannedRowsPassed,
    broadCoverageAccepted: requiredCoverageComplete,
    claim: allPlannedRowsPassed ? 'All rows in the approved plan passed the required recorded cases.'
      : requiredCoverageComplete ? 'Required planned rows passed; approved deferred/excluded rows remain untested.'
        : 'Broad coverage is incomplete; missing, blocked or failed combinations remain unaccepted.' } };
}
