import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const source = await readFile(new URL('../windows/run-windows-client-dotnet-acceptance.ps1', import.meta.url), 'utf8');

test('Windows client dotnet acceptance script source-locks retained build, test, format, and audit evidence', () => {
  assert.match(source, /secure-transmission\.windows-client-dotnet-acceptance-result\.v1/u);
  assert.match(source, /SecureTransmission\.Client\.slnx/u);
  assert.match(source, /\.dotnet\\dotnet\.exe/u);
  assert.match(source, /10\.0\.302/u);
  assert.match(source, /dotnet --info failed/u);
  assert.match(source, /restore/u);
  assert.match(source, /release-build/u);
  assert.match(source, /release-test/u);
  assert.match(source, /format-verify/u);
  assert.match(source, /nuget-vulnerability-audit/u);
  assert.match(source, /windows-client-tests\.trx/u);
  assert.match(source, /retained_trx/u);
  assert.match(source, /total -ge 204/u);
  assert.match(source, /passed -eq \[int\]\$testSummary\.total/u);
  assert.match(source, /has no vulnerable packages/u);
  assert.match(source, /has the following vulnerable packages/u);
  assert.match(source, /command_logs/u);
  assert.match(source, /log_sha256/u);
  assert.match(source, /Local Windows client source\/build\/test\/audit evidence only/u);
});
