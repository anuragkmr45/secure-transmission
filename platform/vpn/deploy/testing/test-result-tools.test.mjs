import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const prepare = fileURLToPath(new URL('./prepare-test-run.mjs', import.meta.url));
const validate = fileURLToPath(new URL('./validate-test-results.mjs', import.meta.url));
const definitions = JSON.parse(await readFile(new URL('./test-cases.json', import.meta.url), 'utf8'));

async function fixture(operation) {
  const directory = await mkdtemp(join(tmpdir(), 'st-tester-tools-'));
  try {
    const machines = join(directory, 'machines.json');
    const results = join(directory, 'results.json');
    await writeFile(machines, JSON.stringify({
      schemaVersion: 1, scope: 'functional', siteId: 'fixture-site', releaseCandidate: 'fixture-candidate',
      sourceRevision: 'a'.repeat(40), releaseManifestSha256: 'b'.repeat(64),
      machines: ['windows', 'macos', 'linux'].map((platform) => ({ targetId: `${platform}-01`, role: 'endpoint', platform })),
    }));
    const create = run(prepare, ['--machines', machines, '--output', results]);
    assert.equal(create.status, 0, create.stderr);
    const report = JSON.parse(await readFile(results, 'utf8'));
    const check = () => run(validate, ['--machines', machines, '--results', results, '--evidence-root', directory]);
    await operation({ directory, machines, results, report, check });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

test('tester inventory has unique IDs and a concrete procedure/outcome for every case', () => {
  assert.ok(definitions.cases.length >= 100);
  assert.equal(new Set(definitions.cases.map((entry) => entry.id)).size, definitions.cases.length);
  for (const entry of definitions.cases) {
    assert.match(entry.id, /^[A-Z]{2,4}-\d{3}$/u);
    assert.ok(['both', 'functional', 'full-ha'].includes(entry.scope));
    assert.ok(entry.platforms.length > 0);
    assert.ok(entry.procedure.length >= 30);
    assert.ok(entry.expected.length >= 30);
  }
});

test('result preparation starts every applicable platform case unexecuted and refuses overwrite', async () => {
  await fixture(async ({ machines, results, report }) => {
    assert.deepEqual(report.results.filter((entry) => entry.caseId === 'AUTH-001').map((entry) => entry.targetId),
      ['windows-01', 'macos-01', 'linux-01']);
    assert.equal(report.results.filter((entry) => entry.caseId === 'PRE-001').length, 1);
    assert.equal(report.results.some((entry) => entry.caseId === 'HA-001'), false);
    assert.ok(report.results.every((entry) => entry.result === 'NOT_RUN' && entry.evidence.length === 0));
    const duplicate = run(prepare, ['--machines', machines, '--output', results]);
    assert.notEqual(duplicate.status, 0);
    assert.match(duplicate.stderr, /exist/iu);
  });
});

test('a blank result report cannot be accepted as completed testing', async () => {
  await fixture(async ({ check }) => {
    const checked = check();
    assert.equal(checked.status, 1);
    const summary = JSON.parse(checked.stderr);
    assert.equal(summary.result, 'fail');
    assert.ok(summary.errors.some((entry) => entry.includes('not passed')));
  });
});

test('result validation binds exact artifacts and rejects modified evidence', async () => {
  await fixture(async ({ directory, results, report, check }) => {
    const evidence = Buffer.from('Deterministic test-tool fixture, not commissioned evidence.\n');
    await writeFile(join(directory, 'fixture-evidence.txt'), evidence);
    report.finishedAtUtc = new Date().toISOString();
    report.thresholds = {
      ...report.thresholds, maximumP95AddedLatencyMs: 20, maximumPacketLossPercent: 0,
      minimumAggregateThroughputMbps: 100, maximumReconnectSeconds: 30, maximumRekeyInterruptionMs: 1000,
      rpoSeconds: 0, rtoSeconds: 300,
    };
    for (const result of report.results) {
      result.result = 'PASS'; result.executedAtUtc = report.finishedAtUtc;
      result.tester = 'fixture-test-runner'; result.actualOutcome = 'Fixture validates tool behavior only.';
      result.evidence = [{ path: 'fixture-evidence.txt', sha256: createHash('sha256').update(evidence).digest('hex') }];
    }
    await writeFile(results, JSON.stringify(report));
    const accepted = check();
    assert.equal(accepted.status, 0, accepted.stderr);
    assert.match(JSON.parse(accepted.stdout).proofBoundary, /does not prove test execution/u);
    await writeFile(join(directory, 'fixture-evidence.txt'), 'changed');
    const altered = check();
    assert.equal(altered.status, 1);
    assert.ok(JSON.parse(altered.stderr).errors.some((entry) => entry.includes('hash mismatch')));
  });
});

test('missing case and duplicate case rows cannot conceal an unexecuted target', async () => {
  await fixture(async ({ results, report, check }) => {
    const missing = report.results.pop();
    report.results.push(report.results[0]);
    await writeFile(results, JSON.stringify(report));
    const checked = check();
    assert.equal(checked.status, 1);
    const errors = JSON.parse(checked.stderr).errors;
    assert.ok(errors.some((entry) => entry.includes('duplicate')));
    assert.ok(errors.some((entry) => entry.includes(`${missing.caseId}/${missing.targetId}`)));
  });
});

function run(script, args) {
  return spawnSync(process.execPath, [script, ...args], { encoding: 'utf8', timeout: 30_000, maxBuffer: 8 * 1024 * 1024 });
}
