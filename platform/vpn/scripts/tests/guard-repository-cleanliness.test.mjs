import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';

const guardPath = join(process.cwd(), 'scripts', 'assurance', 'guard-repository-cleanliness.mjs');

test('repository cleanliness guard allows safe policy and detector references', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-repo-guard-safe-'));
  try {
    await writeFile(
      join(workspace, 'policy.md'),
      [
        'Never send raw seed material through integration APIs.',
        'The detector forbids pfx password and pkcs12 bundle markers.',
        'The following are immediate stop conditions:',
        '- any raw seed in release evidence.',
      ].join('\n'),
      'utf8',
    );
    await writeFile(
      join(workspace, 'detector.mjs'),
      [
        'const FORBIDDEN_STRING_MARKERS = [',
        "  'raw seed',",
        "  'qrng seed',",
        '];',
      ].join('\n'),
      'utf8',
    );

    const result = runGuard(workspace);

    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /Repository cleanliness guard passed/u);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

test('repository cleanliness guard rejects copyable unsafe examples', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-repo-guard-unsafe-'));
  try {
    await writeFile(
      join(workspace, 'unsafe.json'),
      JSON.stringify({ example: `operator supplied ${['raw', ' seed'].join('')} value` }),
      'utf8',
    );

    const result = runGuard(workspace);

    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /unsafe\.json contains copyable secret\/seed wording/u);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

test('repository cleanliness guard rejects runtime evidence and imported archives', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-repo-guard-files-'));
  try {
    const evidenceDirectory = join(workspace, 'component', 'test-evidence');
    const archiveDirectory = join(workspace, 'spikes');
    await mkdir(evidenceDirectory, { recursive: true });
    await mkdir(archiveDirectory, { recursive: true });
    await writeFile(join(evidenceDirectory, 'component-guard-20260727T010203Z.json'), '{}\n', 'utf8');
    await writeFile(join(evidenceDirectory, 'proofpack-20260727T010203.out.log'), 'generated runtime proof\n', 'utf8');
    await writeFile(join(archiveDirectory, 'vendor.tar.gz'), 'not a real archive\n', 'utf8');

    const result = runGuard(workspace);

    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /timestamped runtime evidence/u);
    assert.match(result.stderr, /imported archive/u);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

test('repository cleanliness guard rejects copied recommission runtime state', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-repo-guard-recommission-runtime-'));
  try {
    const runtimeDirectory = join(workspace, 'demo-recommission-20260809-145231', 'runtime');
    await mkdir(runtimeDirectory, { recursive: true });
    await writeFile(join(runtimeDirectory, 'README.txt'), 'generated runtime state\n', 'utf8');

    const result = runGuard(workspace);

    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /copied generated runtime state/u);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

test('repository cleanliness guard rejects runtime secret-bearing paths without relying on extensions', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-repo-guard-runtime-secrets-'));
  try {
    const secretsDirectory = join(workspace, 'release-candidate', 'runtime', 'secrets');
    const tlsDirectory = join(workspace, 'release-candidate', 'runtime', 'tls');
    await mkdir(secretsDirectory, { recursive: true });
    await mkdir(tlsDirectory, { recursive: true });
    await writeFile(join(secretsDirectory, 'session_secret'), 'synthetic-secret\n', 'utf8');
    await writeFile(join(tlsDirectory, 'privkey.pem'), 'synthetic-private-key\n', 'utf8');

    const result = runGuard(workspace);

    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /runtime\/secrets\/session_secret is generated runtime secret material/u);
    assert.match(result.stderr, /runtime\/tls\/privkey\.pem is generated runtime secret material/u);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

test('repository cleanliness guard skips repository-local .NET caches', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-repo-guard-dotnet-cache-'));
  try {
    for (const directory of ['.dotnet-cli-home', '.nuget-packages']) {
      const cacheDirectory = join(workspace, directory);
      await mkdir(cacheDirectory, { recursive: true });
      await writeFile(join(cacheDirectory, 'vendor.zip'), 'local cache content\n', 'utf8');
    }

    const result = runGuard(workspace);

    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /Repository cleanliness guard passed/u);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

function runGuard(workspace) {
  return spawnSync(process.execPath, [guardPath], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      SECURE_TRANSMISSION_REPOSITORY_GUARD_WORKSPACE: workspace,
    },
    encoding: 'utf8',
  });
}
