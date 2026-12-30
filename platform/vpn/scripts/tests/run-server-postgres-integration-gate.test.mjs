import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

const gatePath = join(process.cwd(), 'scripts', 'assurance', 'run-server-postgres-integration-gate.mjs');

test('server PostgreSQL integration gate fails closed when TEST_DATABASE_URL is missing', () => {
  const result = runGate({ TEST_DATABASE_URL: '' });

  assert.notEqual(result.status, 0);
  assert.equal(result.stdout, '');
  const payload = JSON.parse(result.stderr);
  assert.equal(payload.kind, 'secure-transmission.server-postgres-integration-gate-result.v1');
  assert.equal(payload.result, 'fail');
  assert.equal(payload.database_url_present, false);
  assert.match(payload.blocker, /TEST_DATABASE_URL/u);
  assert.equal(payload.proof_boundary.includes('does not print or persist the database URL'), true);
});

test('server PostgreSQL integration gate can require the capacity suite explicitly', () => {
  const result = runGate({ TEST_DATABASE_URL: '' }, ['--include-capacity']);

  assert.notEqual(result.status, 0);
  const payload = JSON.parse(result.stderr);
  assert.equal(payload.capacity_included, true);
  assert.equal(payload.database_url_present, false);
});

test('server PostgreSQL integration gate can write redacted evidence to an output file', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-postgres-gate-output-'));
  try {
    const outputPath = join(workspace, 'postgres-gate.json');
    const result = runGate({ TEST_DATABASE_URL: '' }, [`--output=${outputPath}`]);

    assert.notEqual(result.status, 0);
    const payload = JSON.parse(await readFile(outputPath, 'utf8'));
    assert.equal(payload.result, 'fail');
    assert.equal(payload.database_url_present, false);
    assert.doesNotMatch(JSON.stringify(payload), /postgres:\/\/|TEST_DATABASE_URL=.*@/u);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

test('server PostgreSQL integration gate rejects output paths inside the source tree', () => {
  const result = runGate({ TEST_DATABASE_URL: '' }, ['--output=trackers/server-postgres-integration-evidence.json']);

  assert.notEqual(result.status, 0);
  assert.equal(result.stdout, '');
  const payload = JSON.parse(result.stderr);
  assert.equal(payload.result, 'fail');
  assert.match(payload.error, /inside the source tree/u);
});

test('server PostgreSQL integration gate source-locks the full PostgreSQL suite and skip rejection', async () => {
  const source = await readFile(gatePath, 'utf8');

  assert.match(source, /test\/postgres-tunnel-session\.test\.ts/u);
  assert.match(source, /test\/postgres-gateway-runtime\.test\.ts/u);
  assert.match(source, /test\/postgres-redemption-revocation\.test\.ts/u);
  assert.match(source, /test\/postgres-device-bootstrap-redemption\.test\.ts/u);
  assert.match(source, /test\/postgres-demo-onboarding\.test\.ts/u);
  assert.match(source, /test\/postgres-device-certificate-generation\.test\.ts/u);
  assert.match(source, /test\/postgres-capacity\.test\.ts/u);
  assert.match(source, /rejects_missing_test_database_url/u);
  assert.match(source, /rejects_all_skipped_postgres_suites/u);
  assert.match(source, /reportsSkippedTests/u);
  assert.match(source, /emits_database_url: false/u);
  assert.match(source, /isInsideRepo/u);
  assert.doesNotMatch(source, /stdoutTail|stderrTail/u);
});

for (const [target, minimum] of [['200', '200'], ['300', '301'], ['508', '300'], ['NaN', '300']]) {
  test(`PostgreSQL gate rejects invalid capacity ${target}/${minimum} before any database run`, () => {
    const result = runGate({ TEST_DATABASE_URL: 'deliberately-not-a-database-url' }, [
      '--include-capacity', `--target-sessions=${target}`, `--minimum-sessions=${minimum}`,
    ]);
    assert.notEqual(result.status, 0);
    const payload = JSON.parse(result.stderr);
    assert.equal(payload.result, 'fail');
    assert.equal(payload.runs, undefined);
    assert.match(payload.error, /Capacity evidence requires|must be a positive integer/u);
  });
}

test('PostgreSQL gate rejects source-tree output before executing tests even when a database URL is set', () => {
  const result = runGate({ TEST_DATABASE_URL: 'deliberately-not-a-database-url' }, [
    '--output=trackers/server-postgres-integration-evidence.json',
  ]);
  assert.notEqual(result.status, 0);
  const payload = JSON.parse(result.stderr);
  assert.match(payload.error, /inside the source tree/u);
  assert.equal(payload.runs, undefined);
});

function runGate(extraEnv = {}, args = []) {
  return spawnSync(process.execPath, [gatePath, ...args], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      ...extraEnv,
    },
    encoding: 'utf8',
    maxBuffer: 8 * 1024 * 1024,
    timeout: 15_000,
  });
}
