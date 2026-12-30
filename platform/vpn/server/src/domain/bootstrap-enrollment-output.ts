import {
  closeSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  openSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, isAbsolute, resolve } from 'node:path';

interface OutputOperations {
  write: (descriptor: number, text: string) => void;
  syncFile: (descriptor: number) => void;
  syncDirectory: (path: string) => void;
}

export class BootstrapEnrollmentOutputError extends Error {
  constructor(readonly code: string, message: string) {
    super(message);
    this.name = 'BootstrapEnrollmentOutputError';
  }
}

const operations: OutputOperations = {
  write: (descriptor, text) => writeFileSync(descriptor, text, 'utf8'),
  syncFile: fsyncSync,
  syncDirectory: (path) => {
    // Production runs on Linux. Windows source tests cannot fsync a directory
    // handle, and do not establish target filesystem crash durability.
    if (process.platform === 'win32') return;
    const descriptor = openSync(path, 'r');
    try { fsyncSync(descriptor); } finally { closeSync(descriptor); }
  },
};

function validateOutputParent(path: string): string {
  if (!isAbsolute(path) || /[\u0000-\u001f\u007f]/u.test(path)) {
    throw new BootstrapEnrollmentOutputError('BOOTSTRAP_OUTPUT_UNSAFE', 'MFA enrollment output requires an absolute protected path.');
  }
  const parent = dirname(resolve(path));
  let current = parent;
  const owner = process.getuid?.();
  while (true) {
    const info = lstatSync(current);
    if (!info.isDirectory() || info.isSymbolicLink()) {
      throw new BootstrapEnrollmentOutputError('BOOTSTRAP_OUTPUT_UNSAFE', 'MFA enrollment directory ancestry must contain only real directories.');
    }
    if (process.platform !== 'win32') {
      if ((info.uid !== 0 && info.uid !== owner)
          || (current === parent && (info.mode & 0o077) !== 0)) {
        throw new BootstrapEnrollmentOutputError('BOOTSTRAP_OUTPUT_UNSAFE', 'MFA enrollment output requires a trusted private directory.');
      }
      // A protected per-operation directory may live beneath a root-owned
      // sticky temporary directory. Writing directly into /tmp is forbidden.
      const protectedStickyAncestor = current !== parent && info.uid === 0 && (info.mode & 0o1000) !== 0;
      if ((info.mode & 0o022) !== 0 && !protectedStickyAncestor) {
        throw new BootstrapEnrollmentOutputError('BOOTSTRAP_OUTPUT_UNSAFE', 'MFA enrollment ancestry must not be writable by untrusted users.');
      }
    }
    const next = dirname(current);
    if (next === current) break;
    current = next;
  }
  return parent;
}

/**
 * Reserve output before invoking any database mutation. The caller must invoke
 * writeEnrollment inside its audited transaction, before that transaction can
 * commit. A complete, synced record is retained when commit acknowledgement is
 * uncertain; an incomplete reservation cannot correspond to a committed caller.
 */
export async function withBootstrapEnrollmentOutput<T>(
  outputFile: string,
  mutate: (writeEnrollment: (record: unknown) => void) => Promise<T>,
  overrides: Partial<OutputOperations> = {},
): Promise<T> {
  const parent = validateOutputParent(outputFile);
  const io = { ...operations, ...overrides };
  // wx prevents overwriting or following an existing/symlinked destination.
  const descriptor = openSync(outputFile, 'wx', 0o600);
  const reserved = fstatSync(descriptor);
  let delivered = false;
  let writeAttempted = false;
  try {
    const result = await mutate((record) => {
      if (writeAttempted) throw new BootstrapEnrollmentOutputError('BOOTSTRAP_OUTPUT_REUSED', 'MFA enrollment delivery can occur only once.');
      writeAttempted = true;
      const text = `${JSON.stringify(record)}\n`;
      io.write(descriptor, text);
      io.syncFile(descriptor);
      io.syncDirectory(parent);
      delivered = true;
    });
    if (!delivered) throw new BootstrapEnrollmentOutputError('BOOTSTRAP_OUTPUT_MISSING', 'The administrator transaction did not produce durable MFA enrollment output.');
    return result;
  } catch (error) {
    if (delivered) {
      // No error cause or record bytes are attached: DB errors can contain
      // operational details, and the MFA data must never reach CLI stderr.
      throw new BootstrapEnrollmentOutputError(
        'BOOTSTRAP_RESULT_UNCERTAIN',
        `Administrator bootstrap did not finish cleanly. The private MFA record is retained at ${outputFile}; verify database and audit state before retrying or removing it.`,
      );
    }
    throw error;
  } finally {
    closeSync(descriptor);
    if (!delivered) {
      try {
        const current = lstatSync(outputFile);
        if (!current.isSymbolicLink() && current.dev === reserved.dev && current.ino === reserved.ino) unlinkSync(outputFile);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      }
    }
  }
}
