#!/usr/bin/env node
import { readFile, lstat } from 'node:fs/promises';
import { LinuxPlatform } from '../src/platform.mjs';
import { parseJson } from '../../portable/src/security.mjs';

try {
  const [operation, planPath, ...extra] = process.argv.slice(2);
  if (!['protect', 'status', 'disconnect'].includes(operation) || !planPath?.startsWith('/') || extra.length) {
    throw new Error('Usage: linux-native.mjs protect|status|disconnect /absolute/root-owned-plan.json');
  }
  const adapter = new LinuxPlatform();
  const info = await lstat(planPath);
  if (!info.isFile() || info.isSymbolicLink() || info.uid !== 0 || (info.mode & 0o022) !== 0 || info.size > 65536) {
    throw new Error('The native plan must be a bounded root-owned regular file with protected permissions.');
  }
  await adapter.protectedFile(planPath);
  const plan = parseJson(await readFile(planPath, 'utf8'), 65536);
  process.stdout.write(`${JSON.stringify(await adapter[operation](plan))}\n`);
} catch (error) {
  process.stderr.write(`${JSON.stringify({ result: 'fail', code: error.code ?? 'LINUX_NATIVE_FAILED', message: 'The Linux native operation failed; inspect the commissioned configuration and privileged service logs.' })}\n`);
  process.exitCode = 1;
}
