import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { access, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import { scanReleaseSource } from '../operations/scan-release-source.mjs';

const execFileAsync = promisify(execFile);
const root = fileURLToPath(new URL('../../', import.meta.url));

test('offline source archive includes existing runtime dependencies and governance inputs', async () => {
  const builder = (await readFile(new URL('../operations/build-offline-bundle.sh', import.meta.url), 'utf8')).replaceAll('\r\n', '\n');
  const inputBlock = builder.match(/^source_inputs=\(\n([\s\S]*?)^\)/mu)?.[1];
  assert.ok(inputBlock, 'the source allow-list must remain explicit');
  const inputs = inputBlock.trim().split(/\s+/u);
  await Promise.all(inputs.map((input) => access(join(root, input))));
  for (const dependency of ['shared', 'governance', 'trackers', 'support-assistant', 'demo']) {
    assert.ok(inputs.includes(dependency), `missing release dependency: ${dependency}`);
  }
  const directory = await mkdtemp(join(tmpdir(), 'st-offline-source-'));
  try {
    const fixture = join(directory, 'source');
    await mkdir(fixture);
    for (const input of inputs) await writeFile(join(fixture, input), `${input}\n`);
    const archive = join(directory, 'release.tar');
    await execFileAsync('tar', ['-C', fixture, '-cf', archive, ...inputs]);
    const { stdout } = await execFileAsync('tar', ['-tf', archive]);
    assert.deepEqual(stdout.trim().split(/\r?\n/u).sort(), [...inputs].sort());
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('release scan accepts rejection sentinels and rejects complete key or credential material', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-release-scan-'));
  try {
    await writeFile(join(directory, 'rejection.ts'), "const rejectedHeader = '-----BEGIN PRIVATE KEY-----';\n");
    assert.deepEqual(await scanReleaseSource(directory), []);
    const header = ['-----BEGIN ', 'PRIVATE KEY-----'].join('');
    const footer = ['-----END ', 'PRIVATE KEY-----'].join('');
    await writeFile(join(directory, 'embedded.ts'), `${header}\n${'A'.repeat(64)}\n${footer}\n`);
    await writeFile(join(directory, 'escaped.json'), JSON.stringify({ material: `${header}\n${'B'.repeat(64)}\n${footer}` }));
    await writeFile(join(directory, 'credential.txt'), ['ghp_', 'z'.repeat(32)].join(''));
    assert.deepEqual((await scanReleaseSource(directory)).sort(), ['credential.txt', 'embedded.ts', 'escaped.json']);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
