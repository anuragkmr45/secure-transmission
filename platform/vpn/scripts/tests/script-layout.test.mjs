import assert from 'node:assert/strict';
import { access, readFile, readdir } from 'node:fs/promises';
import test from 'node:test';

const scripts = new URL('../', import.meta.url);

test('script root exposes only the catalog and stable demo launcher', async () => {
  const entries = await readdir(scripts, { withFileTypes: true });
  const rootFiles = entries
    .filter((entry) => !entry.isDirectory())
    .map((entry) => entry.name)
    .sort();
  assert.deepEqual(rootFiles, ['README.md', 'demo-windows.ps1']);

  for (const category of ['assurance', 'demo', 'documents', 'operations', 'windows']) {
    await access(new URL(`../${category}/README.md`, import.meta.url));
  }
});

test('stable demo launcher forwards to the maintained implementation', async () => {
  const wrapper = await readFile(new URL('../demo-windows.ps1', import.meta.url), 'utf8');
  const implementation = await readFile(new URL('../demo/demo-windows.ps1', import.meta.url), 'utf8');

  assert.match(wrapper, /demo\\demo-windows\.ps1/u);
  assert.match(wrapper, /& \$implementation @args/u);
  assert.match(implementation, /\[ValidateSet\(/u);
  for (const action of [
    'setup',
    'refresh',
    'start',
    'stop',
    'status',
    'logs',
    'register-device',
    'build-client',
    'verify-hexdns',
  ]) {
    assert.match(implementation, new RegExp(`'${action}'`, 'u'));
  }
});

test('unreferenced legacy document converter was removed', async () => {
  await assert.rejects(access(new URL('../make_readable_spec_docx.py', import.meta.url)));
});

test('script catalog points operators to production blocker and PostgreSQL gates', async () => {
  const scriptCatalog = await readFile(new URL('../README.md', import.meta.url), 'utf8');
  const assuranceCatalog = await readFile(new URL('../assurance/README.md', import.meta.url), 'utf8');
  const rootReadme = await readFile(new URL('../../README.md', import.meta.url), 'utf8');

  for (const source of [scriptCatalog, assuranceCatalog, rootReadme]) {
    assert.match(source, /STATUS\.md/u);
  }

  assert.match(assuranceCatalog, /run-production-repository-preflight-guard\.mjs/u);
  assert.match(assuranceCatalog, /run-production-readiness-blocker-gate\.mjs/u);
  assert.match(assuranceCatalog, /run-server-postgres-integration-gate\.mjs/u);
  assert.match(assuranceCatalog, /--include-capacity --target-sessions=300 --minimum-sessions=300/u);
  assert.match(assuranceCatalog, /run-control-plane-capacity-gate\.ps1 -RunPostgresIntegration/u);
  assert.match(rootReadme, /skips 25 database-gated tests/u);
  assert.match(rootReadme, /TEST_DATABASE_URL/u);
});
