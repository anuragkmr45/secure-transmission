import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';

const doc = await readFile(new URL('../../Docs/STATUS.md', import.meta.url), 'utf8');

test('production blocker handoff covers every remaining tracker row family', () => {
  for (const rowId of [
    'ST-PROD-001',
    'ST-PROD-002',
    'ST-PROD-003',
    'ST-PROD-004',
    'ST-PROD-005',
    'ST-PROD-006',
    'ST-PROD-007',
    'ST-PROD-008',
    'ST-PROD-009',
    'ST-PROD-010',
    'ST-PROD-011',
    'ST-PROD-012',
    'ST-PROD-013',
  ]) {
    assert.match(doc, new RegExp(rowId, 'u'));
  }
});

test('production blocker handoff tells the operator how to provide secrets safely', () => {
  assert.match(doc, /Do not paste secret values/u);
  assert.match(doc, /set it locally as an environment variable/u);
  assert.match(doc, /TEST_DATABASE_URL is set locally/u);
});

test('production blocker handoff source-locks closure commands for the hardest blockers', () => {
  assert.match(doc, /run-server-postgres-integration-gate\.mjs/u);
  assert.match(doc, /run-production-readiness-blocker-gate\.mjs/u);
  assert.match(doc, /--include-capacity --target-sessions=300 --minimum-sessions=300/u);
  assert.match(doc, /run-control-plane-capacity-gate\.ps1 -RunPostgresIntegration/u);
  assert.match(doc, /guard-repository-cleanliness\.mjs/u);
  assert.match(doc, /run-production-repository-preflight-guard\.mjs/u);
  assert.match(doc, /run-target-packet-path-acceptance-guard\.mjs/u);
  assert.match(doc, /run-vpn-ha-traffic-acceptance-guard\.mjs/u);
  assert.match(doc, /run-windows-client-app-guard-dns-acceptance-guard\.mjs/u);
  assert.match(doc, /run-production-acceptance-dossier-guard\.mjs/u);
});
