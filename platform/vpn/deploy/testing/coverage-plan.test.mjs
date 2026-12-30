import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { assessCoverage, initialCoverageReport, loadCoveragePlan } from './coverage-plan.mjs';

const catalogBytes = await readFile(new URL('./coverage-catalog.json', import.meta.url));
const catalog = JSON.parse(catalogBytes);
const matrix = await readFile(new URL('./OS-COMPATIBILITY-MATRIX.md', import.meta.url));
const definitions = JSON.parse(await readFile(new URL('./test-cases.json', import.meta.url)));
const digest = (value) => createHash('sha256').update(value).digest('hex');
const evidenceBytes = Buffer.from('Fixture approval and evidence; not real acceptance.\n');
const evidence = [{ path: 'fixture-evidence.txt', sha256: digest(evidenceBytes) }];
const now = () => new Date().toISOString();

async function fixture(operation) {
  const directory = await mkdtemp(join(tmpdir(), 'st-broad-coverage-'));
  try {
    const requiredIds = new Set(['windows', 'macos', 'linux'].map((platform) => catalog.rows.find((row) => row.platform === platform).coverageId));
    const approval = { approver: 'fixture-scope-owner', approvedAtUtc: now(), evidence };
    const plan = {
      schemaVersion: 1, planId: 'fixture-broad-plan', matrixDocumentSha256: digest(matrix), baselineCatalogSha256: digest(catalogBytes), approval,
      rows: catalog.rows.map((baseline) => ({ ...baseline, osRelease: `${baseline.releaseFamily}-fixture-build`,
        required: requiredIds.has(baseline.coverageId), supportedHardware: 'Fixture vendor-supported hardware', hardwareExclusions: [],
        ...(requiredIds.has(baseline.coverageId) ? {} : { disposition: { ...approval, result: 'DEFERRED', reason: 'Fixture explicitly demonstrates scoped coverage.' } }),
      })),
    };
    const inventory = { schemaVersion: 1, scope: 'functional', coverageMode: 'broad', siteId: 'fixture-site',
      releaseCandidate: 'fixture-candidate', sourceRevision: 'a'.repeat(40), releaseManifestSha256: 'b'.repeat(64),
      machines: plan.rows.filter((row) => row.required).map((row) => ({
        targetId: `${row.platform}-01`, role: 'endpoint', coverageId: row.coverageId, platform: row.platform,
        osFamily: row.osFamily, osRelease: row.osRelease, architecture: row.architecture, profile: row.profile,
        osVersion: 'fixture-exact-build', kernelVersion: 'fixture-exact-kernel', runtimeProfile: 'fixture-runtime-profile',
        runtimeVersion: 'fixture-pinned-runtime', hardwareModel: 'fixture-model', imageSha256: 'c'.repeat(64),
      })),
    };
    const planPath = join(directory, 'coverage.json'); const machines = join(directory, 'machines.json');
    const results = join(directory, 'results.json');
    const save = async () => { await writeFile(planPath, JSON.stringify(plan)); await writeFile(machines, JSON.stringify(inventory)); };
    await save(); await writeFile(join(directory, 'fixture-evidence.txt'), evidenceBytes);
    const load = () => loadCoveragePlan(planPath, inventory);
    await operation({ directory, plan, inventory, planPath, machines, results, save, load });
  } finally { await rm(directory, { recursive: true, force: true }); }
}

function complete(coverage) {
  const report = initialCoverageReport(coverage);
  for (const result of report.rows) {
    const row = coverage.plan.rows.find((entry) => entry.coverageId === result.coverageId);
    Object.assign(result, { result: row.required ? 'PASS' : row.disposition.result, executedAtUtc: now(), tester: 'fixture-tester',
      actualOutcome: row.required ? 'Fixture target cases accepted.' : 'Explicit approved scope disposition acknowledged.', evidence });
  }
  const passedCases = new Set();
  for (const [coverageId, targets] of coverage.assignments) {
    const row = coverage.plan.rows.find((entry) => entry.coverageId === coverageId);
    for (const target of targets) for (const entry of definitions.cases.filter((entry) => entry.scope !== 'full-ha' && entry.platforms.includes(row.platform))) {
      passedCases.add(`${entry.id}/${target}`);
    }
  }
  return { report, passedCases };
}

test('broad generation retains every requested OS/profile row, including missing machines', async () => {
  await fixture(async ({ planPath, machines, results, load }) => {
    const script = fileURLToPath(new URL('./prepare-test-run.mjs', import.meta.url));
    const result = spawnSync(process.execPath, [script, '--machines', machines, '--coverage-plan', planPath, '--output', results], { encoding: 'utf8', timeout: 30_000 });
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(await readFile(results));
    assert.equal(report.coverage.rows.length, catalog.rows.length);
    assert.equal(report.coverage.rows.filter((row) => row.targetIds.length === 0).length, catalog.rows.length - 3);
    assert.ok(report.coverage.rows.every((row) => row.result === 'NOT_RUN'));
    assert.equal((await load()).mode, 'broad');
  });
});

test('a reduced plan or changed baseline identity cannot erase untested release families', async () => {
  await fixture(async ({ plan, save, load }) => {
    const removed = plan.rows.pop(); await save();
    await assert.rejects(load, /Missing baseline coverage row/u);
    plan.rows.push({ ...removed, architecture: removed.architecture === 'x64' ? 'arm64' : 'x64' }); await save();
    await assert.rejects(load, /Baseline coverage row.*architecture/u);
  });
});

test('one endpoint cannot stand in for another distribution, build, architecture or network profile', async () => {
  await fixture(async ({ inventory, load }) => {
    const target = inventory.machines.find((row) => row.platform === 'linux');
    for (const field of ['osFamily', 'osRelease', 'architecture', 'profile']) {
      const original = target[field]; target[field] = `${original}-different`;
      await assert.rejects(load, new RegExp(`does not match.*${field}`, 'u'));
      target[field] = original;
    }
    target.imageSha256 = 'CHANGE_ME'; await assert.rejects(load, /frozen image/u);
  });
});

test('all-optional plans and unapproved exclusions cannot pass broad acceptance', async () => {
  await fixture(async ({ plan, save, load }) => {
    const required = plan.rows.find((row) => row.platform === 'linux' && row.required);
    required.required = false; await save(); await assert.rejects(load, /requires an explicit approved disposition/u);
    required.disposition = { ...plan.approval, result: 'EXCLUDED', reason: 'Fixture hardware unavailable.' };
    await save(); await assert.rejects(load, /at least one required linux row/u);
  });
});

test('approved deferrals are reported separately and never claim every planned combination passed', async () => {
  await fixture(async ({ load }) => {
    const coverage = await load(); const { report, passedCases } = complete(coverage);
    const assessed = assessCoverage(coverage, report, definitions, 'functional', passedCases);
    assert.deepEqual(assessed.errors, []);
    assert.equal(assessed.summary.requiredCoverageComplete, true);
    assert.equal(assessed.summary.allPlannedRowsPassed, false);
    assert.equal(assessed.summary.deferred, catalog.rows.length - 3);
    assert.match(assessed.summary.claim, /untested/u);
    const unassigned = report.rows.find((row) => row.targetIds.length === 0); unassigned.result = 'PASS';
    assert.ok(assessCoverage(coverage, report, definitions, 'functional', passedCases).errors.some((error) => error.includes('without a matching target')));
  });
});

test('missing result rows, changed plan binding and absent endpoint cases remain unaccepted', async () => {
  await fixture(async ({ load }) => {
    const coverage = await load(); const { report, passedCases } = complete(coverage);
    const removed = report.rows.pop();
    assert.ok(assessCoverage(coverage, report, definitions, 'functional', passedCases).errors.some((error) => error.includes('Missing planned')));
    report.rows.push(removed); report.planSha256 = 'd'.repeat(64);
    assert.match(assessCoverage(coverage, report, definitions, 'functional', passedCases).errors[0], /exact approved coverage plan/u);
    report.planSha256 = coverage.planSha256; passedCases.clear();
    assert.ok(assessCoverage(coverage, report, definitions, 'functional', passedCases).errors.some((error) => error.includes('lacks passing target case')));
  });
});

test('coverage cannot reinterpret a changed release matrix or baseline catalog', async () => {
  await fixture(async ({ plan, save, load }) => {
    const matrixDigest = plan.matrixDocumentSha256;
    plan.matrixDocumentSha256 = '0'.repeat(64); await save(); await assert.rejects(load, /matrix.*digest/iu);
    plan.matrixDocumentSha256 = matrixDigest; plan.baselineCatalogSha256 = '0'.repeat(64);
    await save(); await assert.rejects(load, /catalog digest/u);
  });
});

test('legacy subset results remain explicitly unable to claim broad coverage', async () => {
  const coverage = await loadCoveragePlan(undefined, { machines: [] });
  const assessed = assessCoverage(coverage, undefined, definitions, 'functional', new Set());
  assert.equal(assessed.summary.broadCoverageAccepted, false);
  assert.equal(assessed.summary.allPlannedRowsPassed, false);
  assert.equal(assessCoverage(coverage, { mode: 'broad' }, definitions, 'functional', new Set()).errors.length, 1);
});

test('CLI acceptance checks plan approval evidence and turns broad acceptance off after tampering', async () => {
  await fixture(async ({ directory, planPath, machines, results, load }) => {
    const prepare = fileURLToPath(new URL('./prepare-test-run.mjs', import.meta.url));
    const validate = fileURLToPath(new URL('./validate-test-results.mjs', import.meta.url));
    const args = ['--machines', machines, '--coverage-plan', planPath];
    const created = spawnSync(process.execPath, [prepare, ...args, '--output', results], { encoding: 'utf8', timeout: 30_000 });
    assert.equal(created.status, 0, created.stderr);
    const report = JSON.parse(await readFile(results)); report.finishedAtUtc = now();
    Object.assign(report.thresholds, { maximumP95AddedLatencyMs: 20, maximumPacketLossPercent: 0,
      minimumAggregateThroughputMbps: 100, maximumReconnectSeconds: 30, maximumRekeyInterruptionMs: 1000, rpoSeconds: 0, rtoSeconds: 300 });
    for (const result of report.results) Object.assign(result, { result: 'PASS', executedAtUtc: now(), tester: 'fixture-tester', actualOutcome: 'Fixture validates tools only.', evidence });
    report.coverage = complete(await load()).report; await writeFile(results, JSON.stringify(report));
    const check = () => spawnSync(process.execPath, [validate, ...args, '--results', results, '--evidence-root', directory], { encoding: 'utf8', timeout: 30_000, maxBuffer: 8 * 1024 * 1024 });
    const accepted = check(); assert.equal(accepted.status, 0, accepted.stderr);
    assert.equal(JSON.parse(accepted.stdout).coverage.allPlannedRowsPassed, false);
    await writeFile(join(directory, 'fixture-evidence.txt'), 'tampered');
    const rejected = check(); assert.equal(rejected.status, 1);
    assert.equal(JSON.parse(rejected.stderr).coverage.broadCoverageAccepted, false);
  });
});
