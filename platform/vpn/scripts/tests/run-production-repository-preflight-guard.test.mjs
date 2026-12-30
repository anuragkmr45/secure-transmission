import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

const guardPath = join(process.cwd(), 'scripts', 'assurance', 'run-production-repository-preflight-guard.mjs');

test('production repository preflight guard passes with current tracker state and clean source workspace', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-production-repo-preflight-clean-'));
  try {
    await writeFile(join(workspace, 'README.md'), 'Deterministic source-tree governance fixture.\n', 'utf8');

    const result = runGuard({
      SECURE_TRANSMISSION_REPOSITORY_GUARD_WORKSPACE: workspace,
    });

    assert.equal(result.status, 0, result.stderr);
    const payload = JSON.parse(result.stdout);
    assert.equal(payload.kind, 'secure-transmission.production-repository-preflight-guard-result.v1');
    assert.equal(payload.result, 'pass');
    assert.deepEqual(payload.checks.map((check) => check.id), [
      'generated_tracker_views',
      'production_tracker_status',
      'repository_cleanliness',
      'node_package_supply_chain',
    ]);
    assert.equal(payload.contract_summary.rejects_generated_tracker_drift, true);
    assert.equal(payload.contract_summary.rejects_untracked_external_blockers, true);
    assert.equal(payload.contract_summary.rejects_runtime_evidence, true);
    assert.equal(payload.contract_summary.rejects_missing_package_locks, true);
    assert.equal(payload.contract_summary.rejects_package_lifecycle_scripts, true);
    assert.equal(payload.contract_summary.emits_runtime_evidence, false);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

test('production repository preflight guard source-locks the exact CI child checks', async () => {
  const source = await readFile(guardPath, 'utf8');

  assert.match(source, /scripts\/assurance\/generate-production-tracker-views\.mjs', '--check'/u);
  assert.match(source, /scripts\/assurance\/guard-production-tracker-status\.mjs/u);
  assert.match(source, /scripts\/assurance\/guard-repository-cleanliness\.mjs/u);
  assert.match(source, /scripts\/assurance\/guard-node-package-supply-chain\.mjs/u);
  assert.match(source, /generated tracker drift/u);
  assert.match(source, /untracked external blockers/u);
  assert.match(source, /timestamped runtime evidence/u);
  assert.match(source, /missing package-lock files/u);
  assert.match(source, /root lifecycle scripts/u);
  assert.match(source, /secure-transmission\.production-repository-preflight-guard-result\.v1/u);
});

test('production repository preflight guard fails closed on repository-cleanliness findings', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-production-repo-preflight-'));
  try {
    await writeFile(join(workspace, 'proofpack-20260727T010203.out.log'), 'generated runtime proof\n', 'utf8');

    const result = runGuard({
      SECURE_TRANSMISSION_REPOSITORY_GUARD_WORKSPACE: workspace,
    });

    assert.notEqual(result.status, 0);
    const payload = JSON.parse(result.stderr);
    assert.equal(payload.result, 'fail');
    const failed = payload.checks.find((check) => check.id === 'repository_cleanliness');
    assert.ok(failed, 'repository_cleanliness check did not run');
    assert.notEqual(failed.exitCode, 0);
    assert.match(failed.stderrTail, /timestamped runtime evidence/u);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

function runGuard(extraEnv = {}) {
  return spawnSync(process.execPath, [guardPath], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      ...extraEnv,
    },
    encoding: 'utf8',
    maxBuffer: 24 * 1024 * 1024,
  });
}
