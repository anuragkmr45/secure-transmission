#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isRepositoryEvidencePath } from '../lib/external-evidence-path.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');

const postgresTestFiles = [
  'test/postgres-tunnel-session.test.ts',
  'test/postgres-gateway-runtime.test.ts',
  'test/postgres-redemption-revocation.test.ts',
  'test/postgres-device-bootstrap-redemption.test.ts',
  'test/postgres-demo-onboarding.test.ts',
  'test/postgres-device-certificate-generation.test.ts',
];

const capacityTestFile = 'test/postgres-capacity.test.ts';

function parseArgs(argv) {
  const options = {
    includeCapacity: false,
    targetSessions: '300',
    minimumSessions: '300',
    outputPath: undefined,
  };

  for (const arg of argv) {
    if (arg === '--include-capacity') {
      options.includeCapacity = true;
      continue;
    }
    if (arg.startsWith('--target-sessions=')) {
      options.targetSessions = arg.slice('--target-sessions='.length);
      continue;
    }
    if (arg.startsWith('--minimum-sessions=')) {
      options.minimumSessions = arg.slice('--minimum-sessions='.length);
      continue;
    }
    if (arg.startsWith('--output=')) {
      options.outputPath = arg.slice('--output='.length);
      continue;
    }
    throw new Error(`Unknown argument: ${arg}`);
  }

  return options;
}

function stripAnsi(value) {
  return value.replace(/\u001B\[[0-?]*[ -/]*[@-~]/gu, '');
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex').toUpperCase();
}

function isInsideRepo(path) {
  return isRepositoryEvidencePath(path, root);
}

function npmRun(script, extraEnv = {}) {
  const executable = process.platform === 'win32' ? 'cmd.exe' : 'npm';
  const args = process.platform === 'win32'
    ? ['/d', '/s', '/c', 'npm.cmd', '--prefix', 'server', 'run', script]
    : ['--prefix', 'server', 'run', script];

  const started = Date.now();
  const result = spawnSync(executable, args, {
    cwd: root,
    env: {
      ...process.env,
      FORCE_COLOR: '0',
      NO_COLOR: '1',
      ...extraEnv,
    },
    encoding: 'utf8',
    maxBuffer: 24 * 1024 * 1024,
  });

  return {
    command: `npm --prefix server run ${script}`,
    duration_ms: Date.now() - started,
    exitCode: typeof result.status === 'number' ? result.status : 1,
    signal: result.signal,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
    error: result.error?.message,
  };
}

function positiveInteger(value, name) {
  if (!/^\d+$/u.test(value)) {
    throw new Error(`${name} must be a positive integer.`);
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new Error(`${name} must be a positive integer.`);
  }
  return parsed;
}

function vitestRunPassed(run, expectedFiles) {
  const output = stripAnsi(`${run.stdout}\n${run.stderr}`);
  const missingFiles = expectedFiles.filter((file) => !output.includes(file));
  const testsSummary = output.match(/Tests\s+([\s\S]*?)\r?\n/u)?.[1] ?? '';

  return {
    exitCodeZero: run.exitCode === 0,
    expectedFilesPresent: missingFiles.length === 0,
    missingFiles,
    reportsPassedTests: /\d+\s+passed/u.test(testsSummary),
    reportsSkippedTests: /\d+\s+skipped/u.test(testsSummary) || /Test Files\s+[\s\S]*\d+\s+skipped/u.test(output),
    reportsFailedTests: /\d+\s+failed/u.test(testsSummary) || /Test Files\s+[\s\S]*\d+\s+failed/u.test(output),
    reportsCancelledTests: /\d+\s+cancelled/u.test(testsSummary) || /\b\d+\s+cancelled\b/u.test(output),
  };
}

function runPassed(run, expectedFiles) {
  const checks = vitestRunPassed(run, expectedFiles);
  return {
    ...checks,
    passed:
      checks.exitCodeZero
      && checks.expectedFilesPresent
      && checks.reportsPassedTests
      && !checks.reportsSkippedTests
      && !checks.reportsFailedTests
      && !checks.reportsCancelledTests,
  };
}

let payload;
let exitCode = 0;
let outputPath;

try {
  const options = parseArgs(process.argv.slice(2));
  if (typeof options.outputPath === 'string') {
    const requestedOutputPath = resolve(root, options.outputPath);
    if (isInsideRepo(requestedOutputPath)) {
      throw new Error('--output points inside the source tree; write PostgreSQL live evidence to the approved external evidence store.');
    }
    outputPath = requestedOutputPath;
  }
  const targetSessions = positiveInteger(options.targetSessions, '--target-sessions');
  const minimumSessions = positiveInteger(options.minimumSessions, '--minimum-sessions');
  if (options.includeCapacity && (minimumSessions < 300 || targetSessions < minimumSessions || targetSessions > 507)) {
    throw new Error('Capacity evidence requires 300 <= --minimum-sessions <= --target-sessions <= 507 (the fixture limit).');
  }
  const databaseUrlPresent = typeof process.env.TEST_DATABASE_URL === 'string'
    && process.env.TEST_DATABASE_URL.trim().length > 0;

  if (!databaseUrlPresent) {
    payload = {
      kind: 'secure-transmission.server-postgres-integration-gate-result.v1',
      result: 'fail',
      database_url_present: false,
      capacity_included: options.includeCapacity,
      blocker: 'TEST_DATABASE_URL must point at a disposable or commissioned PostgreSQL database before production PostgreSQL integration evidence can be accepted.',
      expected_postgres_test_files: postgresTestFiles,
      proof_boundary: 'Fails before running Vitest when PostgreSQL connectivity is not configured. This does not print or persist the database URL.',
    };
    exitCode = 1;
  } else {
    const integrationRun = npmRun('test:postgres');
    const integrationChecks = runPassed(integrationRun, postgresTestFiles);
    const runs = [{
      id: 'postgres_integration',
      command: integrationRun.command,
      duration_ms: integrationRun.duration_ms,
      exitCode: integrationRun.exitCode,
      signal: integrationRun.signal,
      checks: integrationChecks,
      stdoutSha256: sha256(integrationRun.stdout),
      stderrSha256: sha256(integrationRun.stderr),
    }];

    if (options.includeCapacity) {
      const capacityRun = npmRun('test:capacity', {
        RUN_CAPACITY_TEST: '1',
        CAPACITY_SESSION_COUNT: String(targetSessions),
        CAPACITY_MINIMUM_SESSION_COUNT: String(minimumSessions),
      });
      runs.push({
        id: 'postgres_capacity',
        command: capacityRun.command,
        duration_ms: capacityRun.duration_ms,
        exitCode: capacityRun.exitCode,
        signal: capacityRun.signal,
        target_sessions: targetSessions,
        minimum_sessions: minimumSessions,
        checks: runPassed(capacityRun, [capacityTestFile]),
        stdoutSha256: sha256(capacityRun.stdout),
        stderrSha256: sha256(capacityRun.stderr),
      });
    }

    const passed = runs.every((run) => run.checks.passed);
    payload = {
      kind: 'secure-transmission.server-postgres-integration-gate-result.v1',
      result: passed ? 'pass' : 'fail',
      database_url_present: true,
      capacity_included: options.includeCapacity,
      runs,
      contract_summary: {
        rejects_missing_test_database_url: true,
        rejects_all_skipped_postgres_suites: true,
        rejects_partial_postgres_file_selection: true,
        rejects_failed_or_cancelled_vitest_runs: true,
        emits_database_url: false,
      },
      proof_boundary: 'Server PostgreSQL integration gate only. It proves the configured database can run migrations and the PostgreSQL-backed store suites selected by server/package.json actually execute without skipped tests. It does not replace HA database failover, backup/restore, production load, packet-path, or site-owner acceptance evidence.',
    };
    exitCode = passed ? 0 : 1;
  }
} catch (error) {
  payload = {
    kind: 'secure-transmission.server-postgres-integration-gate-result.v1',
    result: 'fail',
    error: error?.message ?? String(error),
  };
  exitCode = 1;
}

const output = `${JSON.stringify(payload, null, 2)}\n`;
if (typeof outputPath === 'string') {
  const resolvedOutputPath = resolve(root, outputPath);
  if (isInsideRepo(resolvedOutputPath)) {
    const blockedPayload = {
      kind: 'secure-transmission.server-postgres-integration-gate-result.v1',
      result: 'fail',
      error: `--output points inside the source tree (${resolvedOutputPath}); write PostgreSQL live evidence to the approved external evidence store.`,
    };
    process.stderr.write(`${JSON.stringify(blockedPayload, null, 2)}\n`);
    process.exitCode = 1;
    process.exit();
  }
  mkdirSync(dirname(resolvedOutputPath), { recursive: true });
  writeFileSync(resolvedOutputPath, output, 'utf8');
}
if (exitCode === 0) {
  process.stdout.write(output);
} else {
  process.stderr.write(output);
}
process.exitCode = exitCode;
