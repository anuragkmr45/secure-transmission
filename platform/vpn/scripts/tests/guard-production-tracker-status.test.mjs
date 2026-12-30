import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

const guardPath = join(process.cwd(), 'scripts', 'assurance', 'guard-production-tracker-status.mjs');
const trackerPath = join(process.cwd(), 'trackers', 'secure-transmission-production-tracker.json');
const blockerRegisterPath = join(process.cwd(), 'Docs', 'STATUS.md');

test('production tracker status guard accepts exact governed-software status split', () => {
  const result = runGuard({ trackerPath, blockerRegisterPath });

  assert.equal(result.status, 0, result.stderr);
  const summary = JSON.parse(result.stdout);
  assert.equal(summary.kind, 'secure-transmission.production-tracker-status-guard.v1');
  assert.equal(summary.result, 'pass');
  assert.equal(summary.statusCounts.DEV_VERIFIED, 4);
  assert.equal(summary.statusCounts.BLOCKED_EXTERNAL, 2);
  assert.equal(summary.statusCounts.NOT_STARTED, 7);
  assert.equal(summary.blockedExternalRows.length, 2);
});

test('production tracker status guard rejects vague IN_PROGRESS rows', async () => {
  const fixture = await makeFixture((tracker) => {
    tracker.rows[0].status = 'IN_PROGRESS';
  });
  try {
    const result = runGuard(fixture);

    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /ST-PROD-001 is still IN_PROGRESS/u);
  } finally {
    await cleanupFixture(fixture);
  }
});

test('production tracker status guard rejects external blockers without external owner and register citation', async () => {
  const fixture = await makeFixture((tracker) => {
    const row = tracker.rows.find((item) => item.id === 'ST-PROD-013');
    row.owner = 'secureTransmission';
    row.evidence = row.evidence.split(';').filter((entry) => entry !== 'Docs/STATUS.md#external-blocker-register').join(';');
  });
  try {
    const result = runGuard(fixture);

    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /ST-PROD-013.*evidence does not cite STATUS\.md/u);
    assert.match(result.stderr, /ST-PROD-013.*owner is not an external authority/u);
  } finally {
    await cleanupFixture(fixture);
  }
});

test('production tracker status guard rejects external blocker register drift', async () => {
  const fixture = await makeFixture(
    undefined,
    (register) => register.replace('| ST-PROD-013 |', '| ST-PROD-099 |'),
  );
  try {
    const result = runGuard(fixture);

    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /ST-PROD-013 is BLOCKED_EXTERNAL but is missing from STATUS\.md/u);
    assert.match(result.stderr, /ST-PROD-099 appears in external blocker register but not in tracker/u);
  } finally {
    await cleanupFixture(fixture);
  }
});

async function makeFixture(trackerMutator, registerMutator) {
  const directory = await mkdtemp(join(tmpdir(), 'st-tracker-status-'));
  const fixtureTrackerPath = join(directory, 'tracker.json');
  const fixtureRegisterPath = join(directory, 'register.md');
  const tracker = JSON.parse(await readFile(trackerPath, 'utf8'));
  trackerMutator?.(tracker);
  const register = registerMutator?.(await readFile(blockerRegisterPath, 'utf8')) ?? await readFile(blockerRegisterPath, 'utf8');
  await writeFile(fixtureTrackerPath, `${JSON.stringify(tracker, null, 2)}\n`, 'utf8');
  await writeFile(fixtureRegisterPath, register, 'utf8');
  return { directory, trackerPath: fixtureTrackerPath, blockerRegisterPath: fixtureRegisterPath };
}

async function cleanupFixture(fixture) {
  await rm(fixture.directory, { recursive: true, force: true });
}

function runGuard({ trackerPath: selectedTrackerPath, blockerRegisterPath: selectedRegisterPath }) {
  return spawnSync(process.execPath, [guardPath], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      SECURE_TRANSMISSION_PRODUCTION_TRACKER_PATH: selectedTrackerPath,
      SECURE_TRANSMISSION_EXTERNAL_BLOCKER_REGISTER_PATH: selectedRegisterPath,
    },
    encoding: 'utf8',
  });
}
