import { mkdtemp, mkdir, rm, symlink, truncate, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { AppConfig } from '../src/config.js';
import { verifiedPackageFile } from '../src/routes/demo-onboarding.js';

const cleanup: string[] = [];

afterEach(async () => {
  await Promise.all(cleanup.splice(0).map((path) => rm(path, { recursive: true, force: true })));
});

async function fixture() {
  const parent = await mkdtemp(join(tmpdir(), 'secure-transmission-package-test-'));
  cleanup.push(parent);
  const root = join(parent, 'packages');
  const outside = join(parent, 'outside');
  await Promise.all([mkdir(root), mkdir(outside)]);
  await writeFile(join(root, 'client.zip'), 'signed client package');
  await writeFile(join(outside, 'outside.zip'), 'outside package');
  return {
    root,
    outside,
    config: { demoClientDownloadRoot: root } as AppConfig,
  };
}

describe('demo client package path enforcement', () => {
  it('accepts a regular in-root package and enforces its registered digest', async () => {
    const value = await fixture();
    const file = await verifiedPackageFile(value.config, 'client.zip');
    expect(file.filename).toBe('client.zip');
    expect(file.sizeBytes).toBeGreaterThan(0);
    expect(file).not.toHaveProperty('bytes');
    await expect(verifiedPackageFile(value.config, 'client.zip', {
      filename: file.filename,
      sha256: '0'.repeat(64),
      size_bytes: file.sizeBytes,
    })).rejects.toMatchObject({ code: 'CLIENT_PACKAGE_INTEGRITY_REJECTED' });
  });

  it('rejects parent traversal even when normalization would land back inside the root', async () => {
    const value = await fixture();
    await expect(verifiedPackageFile(value.config, '../outside/outside.zip'))
      .rejects.toMatchObject({ code: 'PACKAGE_PATH_REJECTED' });
    await expect(verifiedPackageFile(value.config, 'sub/../client.zip'))
      .rejects.toMatchObject({ code: 'PACKAGE_PATH_REJECTED' });
  });

  it('rejects a parent-directory symlink or junction that resolves outside the package root', async () => {
    const value = await fixture();
    const escape = join(value.root, 'escape');
    await symlink(value.outside, escape, process.platform === 'win32' ? 'junction' : 'dir');
    await expect(verifiedPackageFile(value.config, 'escape/outside.zip'))
      .rejects.toMatchObject({ code: 'PACKAGE_PATH_REJECTED' });
  });

  it('rejects a sparse package above the streaming size ceiling before hashing it', async () => {
    const value = await fixture();
    const oversized = join(value.root, 'oversized.msi');
    await writeFile(oversized, 'x');
    await truncate(oversized, 256 * 1024 * 1024 + 1);
    await expect(verifiedPackageFile(value.config, 'oversized.msi'))
      .rejects.toMatchObject({ code: 'CLIENT_PACKAGE_NOT_READY' });
  });
});
