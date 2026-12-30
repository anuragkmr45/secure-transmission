import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const source = await readFile(new URL('../assurance/run-control-plane-capacity-gate.ps1', import.meta.url), 'utf8');
const capacityTest = await readFile(new URL('../../server/test/postgres-capacity.test.ts', import.meta.url), 'utf8');

test('capacity gate exposes a demo-safe 200-session minimum with a stronger 300-session default', () => {
  assert.match(source, /\[int\]\$TargetSessions = 300/);
  assert.match(source, /\[int\]\$MinimumSessions = 200/);
  assert.match(source, /if \(\$TargetSessions -lt \$MinimumSessions\)/);
  assert.match(source, /\$env:CAPACITY_MINIMUM_SESSION_COUNT = \[string\]\$MinimumSessions/);
  assert.match(source, /\$env:CAPACITY_SESSION_COUNT = \[string\]\$TargetSessions/);
  assert.match(source, /\$env:RUN_CAPACITY_TEST = '1'/);
  assert.match(source, /npm\.cmd/);
});

test('capacity gate prefers immutable PostgreSQL image evidence', () => {
  assert.match(source, /Resolve-PostgresImageReference/);
  assert.match(source, /@sha256:\[0-9a-f\]\{64\}/);
  assert.match(source, /AllowTagWithoutDigestForDemo/);
  assert.match(source, /Production evidence must use an approved immutable digest/);
});

test('postgres capacity suite supports site-selected target above the configured minimum', () => {
  assert.match(capacityTest, /CAPACITY_MINIMUM_SESSION_COUNT \?\? '300'/);
  assert.match(capacityTest, /minimumSessionCount < 200/);
  assert.match(capacityTest, /sessionCount < minimumSessionCount/);
  assert.match(capacityTest, /CAPACITY_SESSION_COUNT must be an integer between CAPACITY_MINIMUM_SESSION_COUNT and 507/);
});
