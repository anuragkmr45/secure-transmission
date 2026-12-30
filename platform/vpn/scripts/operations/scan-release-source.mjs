import { readdir, readFile } from 'node:fs/promises';
import { join, relative, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

// Match complete material rather than a PEM header alone: the application and
// its negative tests legitimately contain header strings used to reject keys.
const privateKeyBlock = /-----BEGIN ((?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----[ \t]*\r?\n(?:[A-Za-z0-9+/]{1,128}={0,2}[ \t]*\r?\n)+-----END \1-----/u;
const credential = /\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,})\b/u;

export async function scanReleaseSource(directory) {
  const root = resolve(directory);
  const failures = [];
  async function visit(current) {
    for (const entry of await readdir(current, { withFileTypes: true })) {
      const path = join(current, entry.name);
      if (entry.isDirectory()) {
        await visit(path);
      } else if (entry.isFile()) {
        const content = await readFile(path);
        if (content.includes(0)) continue;
        // JSON and source literals can embed a real PEM using escaped newlines.
        const text = content.toString('utf8').replaceAll('\\r\\n', '\n').replaceAll('\\n', '\n');
        if (privateKeyBlock.test(text) || credential.test(text)) {
          failures.push(relative(root, path));
        }
      } else {
        throw new Error(`Release source contains an unsupported non-regular entry: ${relative(root, path)}`);
      }
    }
  }
  await visit(root);
  return failures;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    if (process.argv.length !== 3) throw new Error('Usage: scan-release-source.mjs STAGED_SOURCE_DIRECTORY');
    const failures = await scanReleaseSource(process.argv[2]);
    if (failures.length) throw new Error(`Release source contains private-key or credential material in: ${failures.join(', ')}`);
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
  }
}
