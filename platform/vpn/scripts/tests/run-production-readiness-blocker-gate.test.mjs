import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

const gatePath = join(process.cwd(), 'scripts', 'assurance', 'run-production-readiness-blocker-gate.mjs');

test('production readiness blocker gate fails closed on the current incomplete production state', () => {
  const result = runGate();

  assert.notEqual(result.status, 0);
  assert.equal(result.stdout, '');
  const payload = JSON.parse(result.stderr);
  assert.equal(payload.kind, 'secure-transmission.production-readiness-blocker-gate-result.v1');
  assert.equal(payload.result, 'fail');
  assert.equal(payload.contract_summary.rejects_nonaccepted_production_tracker_rows, true);
  assert.equal(payload.contract_summary.rejects_unpurged_runtime_secret_history, true);
  assert.equal(payload.contract_summary.rejects_missing_postgres_integration_evidence, true);
  assert.equal(payload.contract_summary.rejects_source_tree_live_evidence_path, true);
  assert.ok(payload.blocker_count > 0);
  assert.ok(payload.checks.some((check) => check.id === 'production_tracker_acceptance' && check.result === 'fail'));
  assert.ok(payload.checks.some((check) => check.id === 'runtime_secret_history_purge' && check.result === 'fail'));
  assert.ok(payload.checks.some((check) => check.id === 'server_postgres_integration_evidence' && check.result === 'fail'));
});

test('production readiness blocker gate rejects source-tree PostgreSQL evidence paths', () => {
  const result = runGate({
    SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH: join(process.cwd(), 'trackers', 'server-postgres-integration-evidence.json'),
  });

  assert.notEqual(result.status, 0);
  const payload = JSON.parse(result.stderr);
  const postgresCheck = payload.checks.find((check) => check.id === 'server_postgres_integration_evidence');
  assert.match(JSON.stringify(postgresCheck), /points inside the source tree/u);
});

test('production readiness blocker gate passes only with accepted tracker, purged runtime history, and capacity PostgreSQL evidence', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-readiness-blocker-pass-'));
  try {
    const productionTrackerPath = join(workspace, 'production-tracker.json');
    const runtimeRemediationPath = join(workspace, 'runtime-remediation.json');
    const postgresEvidencePath = join(workspace, 'postgres-evidence.json');
    await writeJson(productionTrackerPath, acceptedTracker());
    await writeJson(runtimeRemediationPath, closedRemediation());
    await writeJson(postgresEvidencePath, acceptedPostgresEvidence());

    const result = runGate({
      SECURE_TRANSMISSION_PRODUCTION_TRACKER_PATH: productionTrackerPath,
      SECURE_TRANSMISSION_RUNTIME_SECRET_REMEDIATION_PATH: runtimeRemediationPath,
      SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH: postgresEvidencePath,
    });

    assert.equal(result.status, 0, result.stderr);
    const payload = JSON.parse(result.stdout);
    assert.equal(payload.result, 'pass');
    assert.equal(payload.blocker_count, 0);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

test('production readiness blocker gate rejects PostgreSQL evidence with raw child output tails', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-readiness-blocker-tail-'));
  try {
    const productionTrackerPath = join(workspace, 'production-tracker.json');
    const runtimeRemediationPath = join(workspace, 'runtime-remediation.json');
    const postgresEvidencePath = join(workspace, 'postgres-evidence.json');
    await writeJson(productionTrackerPath, acceptedTracker());
    await writeJson(runtimeRemediationPath, closedRemediation());
    const evidence = acceptedPostgresEvidence();
    evidence.runs[0].stdoutTail = ['raw child output should not be retained'];
    await writeJson(postgresEvidencePath, evidence);

    const result = runGate({
      SECURE_TRANSMISSION_PRODUCTION_TRACKER_PATH: productionTrackerPath,
      SECURE_TRANSMISSION_RUNTIME_SECRET_REMEDIATION_PATH: runtimeRemediationPath,
      SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH: postgresEvidencePath,
    });

    assert.notEqual(result.status, 0);
    const payload = JSON.parse(result.stderr);
    const postgresCheck = payload.checks.find((check) => check.id === 'server_postgres_integration_evidence');
    assert.match(JSON.stringify(postgresCheck), /raw child output tails/u);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

test('production readiness blocker gate source-locks all release blockers', async () => {
  const source = await readFile(gatePath, 'utf8');

  assert.match(source, /production_tracker_acceptance/u);
  assert.match(source, /runtime_secret_history_purge/u);
  assert.match(source, /server_postgres_integration_evidence/u);
  assert.match(source, /rejects_nonaccepted_production_tracker_rows/u);
  assert.match(source, /rejects_unpurged_runtime_secret_history/u);
  assert.match(source, /rejects_missing_postgres_integration_evidence/u);
  assert.match(source, /rejects_postgres_gate_without_capacity/u);
  assert.match(source, /rejects_source_tree_live_evidence_path/u);
  assert.match(source, /emits_secret_values: false/u);
});

function runGate(extraEnv = {}) {
  return spawnSync(process.execPath, [gatePath], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      ...extraEnv,
    },
    encoding: 'utf8',
    maxBuffer: 8 * 1024 * 1024,
  });
}

async function writeJson(path, value) {
  await writeFile(path, `${JSON.stringify(value, null, 2)}\n`, 'utf8');
}

function acceptedPostgresEvidence() {
  return {
    kind: 'secure-transmission.server-postgres-integration-gate-result.v1',
    result: 'pass',
    database_url_present: true,
    capacity_included: true,
    contract_summary: {
      emits_database_url: false,
    },
    runs: [
      {
        id: 'postgres_integration',
        exitCode: 0,
        checks: passedRunChecks(),
        stdoutSha256: 'A'.repeat(64),
        stderrSha256: 'B'.repeat(64),
      },
      {
        id: 'postgres_capacity',
        exitCode: 0,
        target_sessions: 300,
        minimum_sessions: 300,
        checks: passedRunChecks(),
        stdoutSha256: 'C'.repeat(64),
        stderrSha256: 'D'.repeat(64),
      },
    ],
  };
}

function passedRunChecks() {
  return {
    passed: true, exitCodeZero: true, expectedFilesPresent: true, missingFiles: [],
    reportsPassedTests: true, reportsSkippedTests: false, reportsFailedTests: false,
    reportsCancelledTests: false,
  };
}

function acceptedTracker() {
  return {
    schemaVersion: 1,
    rows: Array.from({ length: 13 }, (_, index) => ({
      id: `ST-PROD-${String(index + 1).padStart(3, '0')}`,
      status: 'ACCEPTED', owner: 'site authority', dependency: 'signed approval',
      approver: 'site security', evidence: 'external signed acceptance report',
      sourceHash: 'A'.repeat(64), retestDate: '2026-01-01',
    })),
  };
}

function closedRemediation() {
  return {
    schemaVersion: 1, status: 'CLOSED',
    requiredPurge: { destructiveHistoryRewritePerformed: true },
    closureEvidence: {
      credentialRotationSha256: 'A'.repeat(64), historyPurgeSha256: 'B'.repeat(64),
      approver: 'site security', approvedAt: '2026-01-01T00:00:00Z',
    },
  };
}

const invalidEvidenceCases = [
  ['empty tracker', (tracker) => { tracker.rows = []; }, 'production_tracker_acceptance'],
  ['missing tracker row', (tracker) => { tracker.rows.pop(); }, 'production_tracker_acceptance'],
  ['duplicate tracker row', (tracker) => { tracker.rows[12] = tracker.rows[0]; }, 'production_tracker_acceptance'],
  ['null tracker row', (tracker) => { tracker.rows[0] = null; }, 'production_tracker_acceptance'],
  ['missing acceptance approver', (tracker) => { delete tracker.rows[0].approver; }, 'production_tracker_acceptance'],
  ['unhashed accepted source', (tracker) => { tracker.rows[0].sourceHash = 'docs'; }, 'production_tracker_acceptance'],
  ['invalid accepted date', (tracker) => { tracker.rows[0].retestDate = '2026-02-30'; }, 'production_tracker_acceptance'],
  ['expired accepted exception', (tracker) => { tracker.rows[0].expiry = '2020-01-01T00:00:00Z'; }, 'production_tracker_acceptance'],
  ['impossible future exception date', (tracker) => { tracker.rows[0].expiry = '2030-02-30'; }, 'production_tracker_acceptance'],
  ['missing closure status', (_tracker, remediation) => { delete remediation.status; }, 'runtime_secret_history_purge'],
  ['missing rotation evidence', (_tracker, remediation) => { delete remediation.closureEvidence; }, 'runtime_secret_history_purge'],
  ['invalid closure approval date', (_tracker, remediation) => { remediation.closureEvidence.approvedAt = '2026-02-30T00:00:00Z'; }, 'runtime_secret_history_purge'],
  ['insufficient capacity', (_tracker, _remediation, evidence) => {
    evidence.runs[1].target_sessions = 200; evidence.runs[1].minimum_sessions = 200;
  }, 'server_postgres_integration_evidence'],
  ['duplicate database run', (_tracker, _remediation, evidence) => { evidence.runs.push(evidence.runs[0]); }, 'server_postgres_integration_evidence'],
  ['null database run', (_tracker, _remediation, evidence) => { evidence.runs[0] = null; }, 'server_postgres_integration_evidence'],
  ['contradictory run checks', (_tracker, _remediation, evidence) => { evidence.runs[0].checks.reportsSkippedTests = true; }, 'server_postgres_integration_evidence'],
  ['nonzero child exit', (_tracker, _remediation, evidence) => { evidence.runs[0].exitCode = 1; }, 'server_postgres_integration_evidence'],
  ['missing output hash', (_tracker, _remediation, evidence) => { delete evidence.runs[0].stdoutSha256; }, 'server_postgres_integration_evidence'],
];

for (const [name, mutate, checkId] of invalidEvidenceCases) {
  test(`production readiness blocker gate rejects ${name}`, async () => {
    const workspace = await mkdtemp(join(tmpdir(), 'st-readiness-invalid-'));
    try {
      const tracker = acceptedTracker();
      const remediation = closedRemediation();
      const evidence = acceptedPostgresEvidence();
      mutate(tracker, remediation, evidence);
      const trackerPath = join(workspace, 'tracker.json');
      const remediationPath = join(workspace, 'remediation.json');
      const evidencePath = join(workspace, 'postgres.json');
      await writeJson(trackerPath, tracker);
      await writeJson(remediationPath, remediation);
      await writeJson(evidencePath, evidence);
      const result = runGate({
        SECURE_TRANSMISSION_PRODUCTION_TRACKER_PATH: trackerPath,
        SECURE_TRANSMISSION_RUNTIME_SECRET_REMEDIATION_PATH: remediationPath,
        SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH: evidencePath,
      });
      assert.notEqual(result.status, 0);
      assert.equal(result.stdout, '');
      assert.equal(JSON.parse(result.stderr).checks.find((check) => check.id === checkId).result, 'fail');
    } finally {
      await rm(workspace, { recursive: true, force: true });
    }
  });
}
