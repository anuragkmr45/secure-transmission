import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';

const guardPath = join(process.cwd(), 'scripts', 'assurance', 'guard-node-package-supply-chain.mjs');

test('node package supply-chain guard accepts private lockfile-backed package islands', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-node-supply-chain-safe-'));
  try {
    await writePackageIsland(join(workspace, 'service'), {
      manifest: {
        name: 'safe-service',
        version: '1.0.0',
        private: true,
        type: 'module',
        scripts: { test: 'node --test' },
      },
      lock: {
        name: 'safe-service',
        version: '1.0.0',
        lockfileVersion: 3,
        requires: true,
        packages: {
          '': {
            name: 'safe-service',
            version: '1.0.0',
          },
        },
      },
    });

    const result = runGuard(workspace);

    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /Node package supply-chain guard passed/u);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

test('node package supply-chain guard rejects package islands without lockfiles', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-node-supply-chain-missing-lock-'));
  try {
    await mkdir(join(workspace, 'tool'), { recursive: true });
    await writeFile(
      join(workspace, 'tool', 'package.json'),
      `${JSON.stringify({ name: 'unsafe-tool', private: true }, null, 2)}\n`,
      'utf8',
    );

    const result = runGuard(workspace);

    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /must have a same-directory package-lock\.json/u);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

test('node package supply-chain guard rejects lifecycle scripts and mismatched lockfiles', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-node-supply-chain-lifecycle-'));
  try {
    await writePackageIsland(join(workspace, 'service'), {
      manifest: {
        name: 'lifecycle-service',
        version: '1.0.0',
        private: false,
        scripts: { postinstall: 'node scripts/postinstall.js' },
      },
      lock: {
        name: 'other-service',
        version: '1.0.0',
        lockfileVersion: 2,
        packages: {
          '': {
            name: 'other-service',
            version: '1.0.0',
          },
        },
      },
    });

    const result = runGuard(workspace);

    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /must set "private": true/u);
    assert.match(result.stderr, /declares root lifecycle scripts: postinstall/u);
    assert.match(result.stderr, /must use lockfileVersion 3/u);
    assert.match(result.stderr, /name must match/u);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

async function writePackageIsland(directory, { manifest, lock }) {
  await mkdir(directory, { recursive: true });
  await writeFile(join(directory, 'package.json'), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  await writeFile(join(directory, 'package-lock.json'), `${JSON.stringify(lock, null, 2)}\n`, 'utf8');
}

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
