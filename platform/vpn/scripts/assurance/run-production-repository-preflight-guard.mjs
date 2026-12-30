import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const checks = [
  {
    id: 'generated_tracker_views',
    name: 'generated tracker Markdown/CSV views match the machine-authoritative JSON tracker',
    args: ['scripts/assurance/generate-production-tracker-views.mjs', '--check'],
    rejects: ['generated tracker drift', 'stale production tracker views'],
  },
  {
    id: 'production_tracker_status',
    name: 'production tracker statuses are accountable and external blockers are registered',
    args: ['scripts/assurance/guard-production-tracker-status.mjs'],
    rejects: ['vague IN_PROGRESS rows', 'untracked external blockers', 'internal ownership of external blockers'],
  },
  {
    id: 'repository_cleanliness',
    name: 'repository contains only governed source, deterministic fixtures and current evidence indexes',
    args: ['scripts/assurance/guard-repository-cleanliness.mjs'],
    rejects: ['timestamped runtime evidence', 'imported archives', 'macOS metadata', 'copyable unsafe material examples'],
  },
  {
    id: 'node_package_supply_chain',
    name: 'Node package islands are private, lockfile-backed, and free of root lifecycle scripts',
    args: ['scripts/assurance/guard-node-package-supply-chain.mjs'],
    rejects: ['missing package-lock files', 'public package islands', 'root lifecycle scripts', 'lockfile drift'],
  },
];

const results = checks.map(runCheck);
const failedChecks = results.filter((result) => result.exitCode !== 0);
const payload = {
  kind: 'secure-transmission.production-repository-preflight-guard-result.v1',
  result: failedChecks.length === 0 ? 'pass' : 'fail',
  repository: repoRoot,
  contract_summary: {
    checks: checks.length,
    rejects_generated_tracker_drift: true,
    rejects_untracked_external_blockers: true,
    rejects_runtime_evidence: true,
    rejects_imported_archives: true,
    rejects_secret_material_examples: true,
    rejects_missing_package_locks: true,
    rejects_package_lifecycle_scripts: true,
    emits_runtime_evidence: false,
  },
  checks: results.map((result) => summarizeResult(result, failedChecks.includes(result))),
  proof_boundary:
    'Source-tree CI/offline release preflight only. It does not replace live on-prem acceptance, site owner signatures, commissioned target evidence or immutable evidence-store custody.',
};

const output = `${JSON.stringify(payload, null, 2)}\n`;
if (failedChecks.length > 0) {
  process.stderr.write(output);
  process.exit(1);
}

process.stdout.write(output);

function runCheck(check) {
  const spawned = spawnSync(process.execPath, check.args, {
    cwd: repoRoot,
    env: process.env,
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  });

  return {
    ...check,
    command: ['node', ...check.args].join(' '),
    exitCode: spawned.status ?? 1,
    signal: spawned.signal,
    error: spawned.error?.message,
    stdout: spawned.stdout ?? '',
    stderr: spawned.stderr ?? '',
  };
}

function summarizeResult(result, includeDiagnostics) {
  const summary = {
    id: result.id,
    name: result.name,
    command: result.command,
    exitCode: result.exitCode,
    rejects: result.rejects,
    stdoutSha256: sha256(result.stdout),
    stderrSha256: sha256(result.stderr),
  };
  if (result.signal) summary.signal = result.signal;
  if (result.error) summary.error = result.error;
  if (includeDiagnostics) {
    summary.stdoutTail = tail(result.stdout);
    summary.stderrTail = tail(result.stderr);
  }
  return summary;
}

function sha256(value) {
  return createHash('sha256').update(value, 'utf8').digest('hex').toUpperCase();
}

function tail(value) {
  const normalized = value.trim();
  if (normalized.length <= 4000) return normalized;
  return normalized.slice(-4000);
}
