import { existsSync, fsyncSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { mkdtemp, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { withBootstrapEnrollmentOutput } from '../src/domain/bootstrap-enrollment-output.js';

const enrollment = { id: 'fixture-admin-id', username: 'fixture-admin', mfa_enrollment: { secret: 'fixture-only-private-enrollment' } };

async function workspace(operation: (directory: string) => Promise<void>) {
  const directory = await mkdtemp(join(tmpdir(), 'st-bootstrap-delivery-'));
  try { await operation(directory); }
  finally { await rm(directory, { recursive: true, force: true }); }
}

describe('initial administrator durable MFA delivery', () => {
  it('reserves a new private file before invoking any database mutation', async () => {
    await workspace(async (directory) => {
      const output = join(directory, 'enrollment.json');
      writeFileSync(output, 'existing private record', { mode: 0o600 });
      const mutate = vi.fn();
      await expect(withBootstrapEnrollmentOutput(output, mutate)).rejects.toMatchObject({ code: 'EEXIST' });
      expect(mutate).not.toHaveBeenCalled();
      expect(readFileSync(output, 'utf8')).toBe('existing private record');
    });
  });

  it('delivers and syncs the complete enrollment before the caller can commit', async () => {
    await workspace(async (directory) => {
      const output = join(directory, 'enrollment.json');
      const checkpoints: string[] = [];
      const result = await withBootstrapEnrollmentOutput(output, async (write) => {
        checkpoints.push('begin');
        write(enrollment);
        expect(JSON.parse(readFileSync(output, 'utf8'))).toEqual(enrollment);
        expect(checkpoints).toEqual(['begin', 'file-synced', 'directory-synced']);
        checkpoints.push('commit');
        return { id: enrollment.id };
      }, {
        syncFile: (descriptor) => { fsyncSync(descriptor); checkpoints.push('file-synced'); },
        syncDirectory: () => { checkpoints.push('directory-synced'); },
      });
      expect(result.id).toBe(enrollment.id);
      expect(checkpoints.at(-1)).toBe('commit');
      if (process.platform !== 'win32') expect(statSync(output).mode & 0o077).toBe(0);
    });
  });

  it('write failure rejects the transaction callback before commit and removes its incomplete reservation', async () => {
    await workspace(async (directory) => {
      const output = join(directory, 'enrollment.json');
      let stagedAdministrator = false;
      let committed = false;
      let rolledBack = false;
      await expect(withBootstrapEnrollmentOutput(output, async (write) => {
        try {
          stagedAdministrator = true;
          write(enrollment);
          committed = true;
          return enrollment.id;
        } catch (error) {
          stagedAdministrator = false;
          rolledBack = true;
          throw error;
        }
      }, { write: () => { throw Object.assign(new Error('fixture disk full'), { code: 'ENOSPC' }); } })).rejects.toMatchObject({ code: 'ENOSPC' });
      expect({ stagedAdministrator, committed, rolledBack }).toEqual({ stagedAdministrator: false, committed: false, rolledBack: true });
      expect(existsSync(output)).toBe(false);
    });
  });

  it('file sync failure prevents commit even after bytes have been written', async () => {
    await workspace(async (directory) => {
      const output = join(directory, 'enrollment.json');
      const commit = vi.fn();
      await expect(withBootstrapEnrollmentOutput(output, async (write) => {
        write(enrollment);
        commit();
      }, { syncFile: () => { throw Object.assign(new Error('fixture sync failure'), { code: 'EIO' }); } })).rejects.toMatchObject({ code: 'EIO' });
      expect(commit).not.toHaveBeenCalled();
      expect(existsSync(output)).toBe(false);
    });
  });

  it('directory sync failure also prevents transaction commit', async () => {
    await workspace(async (directory) => {
      const output = join(directory, 'enrollment.json');
      const commit = vi.fn();
      await expect(withBootstrapEnrollmentOutput(output, async (write) => {
        write(enrollment);
        commit();
      }, { syncDirectory: () => { throw Object.assign(new Error('fixture directory sync failure'), { code: 'EIO' }); } })).rejects.toMatchObject({ code: 'EIO' });
      expect(commit).not.toHaveBeenCalled();
      expect(existsSync(output)).toBe(false);
    });
  });

  it('uncertain commit retains complete recoverable MFA without placing its secret in the error', async () => {
    await workspace(async (directory) => {
      const output = join(directory, 'enrollment.json');
      let observedError: unknown;
      try {
        await withBootstrapEnrollmentOutput(output, async (write) => {
          write(enrollment);
          throw new Error(`fixture commit acknowledgement lost: ${enrollment.mfa_enrollment.secret}`);
        });
      } catch (error) { observedError = error; }
      expect(observedError).toMatchObject({ code: 'BOOTSTRAP_RESULT_UNCERTAIN' });
      expect(String(observedError)).toContain('verify database and audit state');
      expect(String(observedError)).not.toContain(enrollment.mfa_enrollment.secret);
      expect((observedError as Error).cause).toBeUndefined();
      expect(JSON.parse(readFileSync(output, 'utf8'))).toEqual(enrollment);
    });
  });

  it('rejects a directory alias before a database callback can run', async () => {
    await workspace(async (directory) => {
      const alias = `${directory}-alias`;
      try {
        await symlink(directory, alias, process.platform === 'win32' ? 'junction' : 'dir');
        const mutate = vi.fn();
        await expect(withBootstrapEnrollmentOutput(join(alias, 'enrollment.json'), mutate)).rejects.toMatchObject({ code: 'BOOTSTRAP_OUTPUT_UNSAFE' });
        expect(mutate).not.toHaveBeenCalled();
      } finally { await rm(alias, { force: true }); }
    });
  });
});
