import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { access, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const bash = process.platform === 'win32' ? 'C:/Program Files/Git/bin/bash.exe' : 'bash';
const digest = createHash('sha256').update('offline fixture\n').digest('hex');

async function withBundle(callback) {
  const directory = await mkdtemp(join(tmpdir(), 'st-offline-verifier-'));
  try {
    const bundle = join(directory, 'bundle');
    await mkdir(bundle);
    const script = join(directory, 'verify-bundle.sh');
    const source = await readFile(new URL('../../deploy/kubernetes/offline/verify-bundle.sh', import.meta.url), 'utf8');
    await writeFile(script, source.replaceAll('\r\n', '\n'));
    await writeFile(join(bundle, 'payload.bin'), 'offline fixture\n');
    const example = await readFile(new URL('../../deploy/kubernetes/offline/artifacts.lock.example.tsv', import.meta.url), 'utf8');
    const rows = example.trim().split(/\r?\n/u).filter((line) => !line.startsWith('#')).map((line) => {
      const [kind, name] = line.split('\t');
      return [kind, name, 'payload.bin', digest,
        kind === 'image' ? `registry.internal/${name}@sha256:${digest}` : '-',
        kind === 'image' ? `sha256:${digest}` : '-'];
    });
    const lock = join(bundle, 'artifacts.lock.tsv');
    const run = async (changedRows = rows) => {
      await writeFile(lock, changedRows.map((row) => row.join('\t')).join('\n'));
      return execFileAsync(bash, [script.replaceAll('\\', '/'), bundle.replaceAll('\\', '/'), lock.replaceAll('\\', '/')]);
    };
    await callback({ directory, bundle, rows, run });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

test('offline verifier processes a required final row without a trailing newline', async () => {
  await access(bash).catch((error) => { if (process.platform === 'win32') throw error; });
  await withBundle(async ({ run }) => {
    const { stdout } = await run();
    assert.match(stdout, /all payload SHA-256 checks passed/u);
  });
});

test('offline verifier rejects malformed canonical digests and mismatched immutable references', async () => {
  await withBundle(async ({ rows, run }) => {
    const image = rows.find((row) => row[0] === 'image');
    image[5] = `sha256:a${'z'.repeat(63)}`;
    await assert.rejects(run(), /invalid image digest/u);
    image[5] = `sha256:${'b'.repeat(64)}`;
    await assert.rejects(run(), /runtime reference digest differs/u);
    image[5] = `sha256:${digest}`;
    image[4] = 'registry.internal/secure-transmission-api:latest';
    await assert.rejects(run(), /must use its canonical digest/u);
  });
});

test('offline verifier rejects an artifact beneath a directory link outside the bundle', async () => {
  await withBundle(async ({ directory, bundle, rows, run }) => {
    const outside = join(directory, 'outside');
    await mkdir(outside);
    await writeFile(join(outside, 'payload.bin'), 'offline fixture\n');
    await symlink(outside, join(bundle, 'linked'), process.platform === 'win32' ? 'junction' : 'dir');
    rows[0][2] = 'linked/payload.bin';
    await assert.rejects(run(), /artifact path escapes the bundle/u);
  });
});
