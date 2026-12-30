#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isRepositoryEvidencePath } from '../lib/external-evidence-path.mjs';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const productionTrackerPath = resolve(
  process.env.SECURE_TRANSMISSION_PRODUCTION_TRACKER_PATH
  ?? join(repoRoot, 'trackers', 'secure-transmission-production-tracker.json'),
);
const runtimeSecretRemediationPath = resolve(
  process.env.SECURE_TRANSMISSION_RUNTIME_SECRET_REMEDIATION_PATH
  ?? join(repoRoot, 'trackers', 'runtime-secret-exposure-remediation.json'),
);
const configuredPostgresEvidencePath = process.env.SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH;
const postgresEvidencePath = configuredPostgresEvidencePath
  ? resolve(configuredPostgresEvidencePath)
  : undefined;

const checks = [];
let exitCode = 0;

try {
  const productionTracker = await readJson(productionTrackerPath);
  checks.push(checkProductionTracker(productionTracker));
} catch (error) {
  checks.push(failedCheck('production_tracker_acceptance', `Unable to read production tracker: ${error.message}`));
}

try {
  const runtimeSecretRemediation = await readJson(runtimeSecretRemediationPath);
  checks.push(checkRuntimeSecretRemediation(runtimeSecretRemediation));
} catch (error) {
  checks.push(failedCheck('runtime_secret_history_purge', `Unable to read runtime secret remediation tracker: ${error.message}`));
}

if (!postgresEvidencePath) {
  checks.push(failedCheck(
    'server_postgres_integration_evidence',
    'SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH must point at the external evidence-store PostgreSQL gate report; live evidence must not default into the source tree.',
  ));
} else {
  try {
    if (isInsideRepo(postgresEvidencePath)) {
      checks.push(failedCheck(
        'server_postgres_integration_evidence',
        `SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH points inside the source tree (${displayPath(postgresEvidencePath)}); write live PostgreSQL evidence to the approved external evidence store.`,
      ));
    } else {
      const postgresEvidence = await readJson(postgresEvidencePath);
      checks.push(checkPostgresEvidence(postgresEvidence));
    }
  } catch (error) {
    checks.push(failedCheck(
      'server_postgres_integration_evidence',
      `Missing accepted PostgreSQL gate evidence at ${postgresEvidencePath}. Run node scripts/assurance/run-server-postgres-integration-gate.mjs --include-capacity --target-sessions=300 --minimum-sessions=300 --output=<external-evidence-store>/server-postgres-integration-evidence.json with TEST_DATABASE_URL set locally, then set SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH to that report.`,
    ));
  }
}

const failed = checks.filter((check) => check.result !== 'pass');
exitCode = failed.length === 0 ? 0 : 1;

const payload = {
  kind: 'secure-transmission.production-readiness-blocker-gate-result.v1',
  result: exitCode === 0 ? 'pass' : 'fail',
  repository: repoRoot,
  checks,
  blocker_count: failed.reduce((count, check) => count + (check.blockers?.length ?? 1), 0),
  contract_summary: {
    rejects_nonaccepted_production_tracker_rows: true,
    rejects_unpurged_runtime_secret_history: true,
    rejects_missing_postgres_integration_evidence: true,
    rejects_postgres_gate_without_capacity: true,
    rejects_source_tree_live_evidence_path: true,
    rejects_incomplete_or_duplicate_tracker_rows: true,
    rejects_unrecorded_credential_rotation: true,
    minimum_capacity_sessions: 300,
    emits_secret_values: false,
  },
  proof_boundary:
    'Release-readiness blocker gate only. It does not run destructive Git history rewrite, rotate secrets, contact external services, run PostgreSQL tests, or replace commissioned site/target evidence; it fails closed until those independent evidence artifacts are present.',
};

const output = `${JSON.stringify(payload, null, 2)}\n`;
if (exitCode === 0) {
  process.stdout.write(output);
} else {
  process.stderr.write(output);
}
process.exitCode = exitCode;

async function readJson(path) {
  return JSON.parse(await readFile(path, 'utf8'));
}

function checkProductionTracker(tracker) {
  if (!tracker || tracker.schemaVersion !== 1 || !Array.isArray(tracker.rows)) {
    return failedCheck('production_tracker_acceptance', 'Production tracker must be schemaVersion 1 with rows.');
  }

  const requiredIds = Array.from({ length: 13 }, (_, index) => `ST-PROD-${String(index + 1).padStart(3, '0')}`);
  const ids = new Set();
  const shapeErrors = [];
  for (const row of tracker.rows) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) {
      shapeErrors.push('Every production tracker row must be an object.');
      continue;
    }
    if (!requiredIds.includes(row.id)) shapeErrors.push('Production tracker contains an unknown row ID.');
    if (ids.has(row.id)) shapeErrors.push(`Duplicate production tracker row: ${row.id}.`);
    ids.add(row.id);
    for (const field of ['owner', 'dependency', 'evidence', 'approver']) {
      if (typeof row[field] !== 'string' || !row[field].trim()) {
        shapeErrors.push(`${row.id ?? 'unknown row'} is missing ${field}.`);
      }
    }
    if (row.status === 'ACCEPTED') {
      if (typeof row.sourceHash !== 'string' || !row.sourceHash.split(';').every(isSha256)) {
        shapeErrors.push(`${row.id} accepted evidence must retain SHA-256 source hashes.`);
      }
      if (typeof row.retestDate !== 'string' || !/^\d{4}-\d{2}-\d{2}$/u.test(row.retestDate)
          || !Number.isFinite(Date.parse(`${row.retestDate}T00:00:00Z`))
          || new Date(`${row.retestDate}T00:00:00Z`).toISOString().slice(0, 10) !== row.retestDate
          || row.retestDate > new Date().toISOString().slice(0, 10)) {
        shapeErrors.push(`${row.id} accepted evidence must retain a valid, nonfuture retestDate.`);
      }
      if (row.expiry !== null && row.expiry !== undefined) {
        const expiry = typeof row.expiry === 'string' && /^\d{4}-\d{2}-\d{2}$/u.test(row.expiry)
          ? `${row.expiry}T00:00:00Z` : row.expiry;
        if (!isUtcTimestamp(expiry) || Date.parse(expiry) <= Date.now()) {
          shapeErrors.push(`${row.id} accepted exception has an invalid or expired expiry.`);
        }
      }
    }
  }
  for (const id of requiredIds) {
    if (!ids.has(id)) shapeErrors.push(`Missing required production tracker row: ${id}.`);
  }
  if (shapeErrors.length > 0) {
    return { id: 'production_tracker_acceptance', result: 'fail', blockers: shapeErrors };
  }

  const incompleteRows = tracker.rows
    .filter((row) => row.status !== 'ACCEPTED')
    .map((row) => ({
      id: row.id,
      status: row.status,
      owner: row.owner,
      dependency: row.dependency,
    }));

  if (incompleteRows.length > 0) {
    return {
      id: 'production_tracker_acceptance',
      result: 'fail',
      blockers: incompleteRows,
      summary: `${incompleteRows.length} production tracker rows are not ACCEPTED.`,
    };
  }

  return {
    id: 'production_tracker_acceptance',
    result: 'pass',
    accepted_rows: tracker.rows.length,
  };
}

function checkRuntimeSecretRemediation(remediation) {
  const destructiveHistoryRewritePerformed = remediation?.requiredPurge?.destructiveHistoryRewritePerformed === true;
  const blockers = [];

  if (remediation?.schemaVersion !== 1 || remediation?.status !== 'CLOSED') {
    blockers.push('runtime secret remediation must be schemaVersion 1 with status CLOSED');
  }
  if (!destructiveHistoryRewritePerformed) {
    blockers.push('destructive history rewrite/purge has not been recorded as performed');
  }
  const closure = remediation?.closureEvidence;
  if (!isSha256(closure?.credentialRotationSha256) || !isSha256(closure?.historyPurgeSha256)
      || typeof closure?.approver !== 'string' || !closure.approver.trim()
      || !isUtcTimestamp(closure?.approvedAt) || Date.parse(closure.approvedAt) > Date.now()) {
    blockers.push('credential rotation and history purge require SHA-256 closure evidence, approver and a valid nonfuture UTC approvedAt');
  }

  if (blockers.length > 0) {
    return {
      id: 'runtime_secret_history_purge',
      result: 'fail',
      blockers,
      exposed_object_count: remediation?.historyExposure?.exposedObjects?.length ?? null,
    };
  }

  return {
    id: 'runtime_secret_history_purge',
    result: 'pass',
    status: remediation.status,
  };
}

function checkPostgresEvidence(evidence) {
  const blockers = [];
  if (evidence?.kind !== 'secure-transmission.server-postgres-integration-gate-result.v1') {
    blockers.push('PostgreSQL evidence kind is not the server PostgreSQL integration gate result.');
  }
  if (evidence?.result !== 'pass') {
    blockers.push('PostgreSQL evidence result is not pass.');
  }
  if (evidence?.database_url_present !== true) {
    blockers.push('PostgreSQL evidence does not prove TEST_DATABASE_URL was present.');
  }
  if (evidence?.capacity_included !== true) {
    blockers.push('PostgreSQL evidence does not include the capacity suite.');
  }
  if (evidence?.contract_summary?.emits_database_url !== false) {
    blockers.push('PostgreSQL evidence does not prove database URL redaction.');
  }

  const runs = Array.isArray(evidence?.runs) ? evidence.runs : [];
  const runIds = new Set(runs.map((run) => run?.id));
  if (runs.length !== 2 || runIds.size !== 2) blockers.push('Exactly one integration and one capacity run must be present.');
  if (!runIds.has('postgres_integration')) blockers.push('PostgreSQL integration run evidence is missing.');
  if (!runIds.has('postgres_capacity')) blockers.push('PostgreSQL capacity run evidence is missing.');
  for (const run of runs) {
    if (!run || typeof run !== 'object' || Array.isArray(run)) {
      blockers.push('PostgreSQL run evidence must be an object.');
      continue;
    }
    const checks = run.checks;
    if (checks?.passed !== true || checks.exitCodeZero !== true || checks.expectedFilesPresent !== true
        || checks.reportsPassedTests !== true || checks.reportsSkippedTests !== false
        || checks.reportsFailedTests !== false || checks.reportsCancelledTests !== false
        || !Array.isArray(checks.missingFiles) || checks.missingFiles.length !== 0
        || run.exitCode !== 0 || (run.signal !== null && run.signal !== undefined)) {
      blockers.push(`${run?.id ?? 'unknown PostgreSQL run'} did not pass all skip/fail/cancel checks.`);
    }
    if (!isSha256(run.stdoutSha256) || !isSha256(run.stderrSha256)) {
      blockers.push(`${run.id ?? 'unknown PostgreSQL run'} is missing output hashes.`);
    }
    if (run.id === 'postgres_capacity'
        && (!Number.isSafeInteger(run.target_sessions) || !Number.isSafeInteger(run.minimum_sessions)
          || run.minimum_sessions < 300 || run.target_sessions < run.minimum_sessions || run.target_sessions > 507)) {
      blockers.push('PostgreSQL capacity evidence must prove at least 300 target and minimum sessions within the 507-session fixture limit.');
    }
    if ('stdoutTail' in run || 'stderrTail' in run) {
      blockers.push(`${run?.id ?? 'unknown PostgreSQL run'} evidence includes raw child output tails.`);
    }
  }

  if (blockers.length > 0) {
    return {
      id: 'server_postgres_integration_evidence',
      result: 'fail',
      blockers,
    };
  }

  return {
    id: 'server_postgres_integration_evidence',
    result: 'pass',
    run_ids: [...runIds].sort(),
  };
}

function isSha256(value) {
  return typeof value === 'string' && /^[a-f0-9]{64}$/iu.test(value);
}

function isUtcTimestamp(value) {
  return typeof value === 'string'
    && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(value)
    && Number.isFinite(Date.parse(value))
    && new Date(value).toISOString().replace('.000Z', 'Z') === value.replace('.000Z', 'Z');
}

function failedCheck(id, message) {
  return {
    id,
    result: 'fail',
    blockers: [message],
  };
}

function displayPath(path) {
  return path.startsWith(repoRoot) ? path.slice(repoRoot.length + 1).replaceAll('\\', '/') : path;
}

function isInsideRepo(path) {
  return isRepositoryEvidencePath(path, repoRoot);
}
