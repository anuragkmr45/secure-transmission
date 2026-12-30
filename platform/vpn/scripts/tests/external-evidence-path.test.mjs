import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { isRepositoryEvidencePath } from '../lib/external-evidence-path.mjs';

test('live evidence path boundary resolves missing components and directory junctions', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-evidence-boundary-'));
  try {
    const repository = join(workspace, 'repository');
    await mkdir(repository);
    assert.equal(isRepositoryEvidencePath(repository, repository), true);
    assert.equal(isRepositoryEvidencePath(join(repository, 'missing', 'evidence.json'), repository), true);
    assert.equal(isRepositoryEvidencePath(join(workspace, 'repository-backup', 'evidence.json'), repository), false);
    const alias = join(workspace, 'evidence-alias');
    await symlink(repository, alias, process.platform === 'win32' ? 'junction' : 'dir');
    assert.equal(isRepositoryEvidencePath(join(alias, 'new', 'evidence.json'), repository), true);
    assert.equal(isRepositoryEvidencePath(join(workspace, 'external', 'evidence.json'), repository), false);
    const danglingAlias = join(workspace, 'dangling-evidence-alias');
    await symlink(join(repository, 'not-created'), danglingAlias, process.platform === 'win32' ? 'junction' : 'dir');
    assert.throws(() => isRepositoryEvidencePath(join(danglingAlias, 'evidence.json'), repository));
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});
