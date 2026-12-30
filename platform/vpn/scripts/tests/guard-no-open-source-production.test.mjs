import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

const guardPath = join(process.cwd(), 'scripts', 'assurance', 'guard-no-open-source-production.mjs');

test('OSS governance guard passes the approved strongSwan tunnel interpretation', () => {
  const result = runGuard();

  assert.equal(result.status, 0, result.stderr);
  const payload = JSON.parse(result.stdout);
  assert.equal(payload.kind, 'secure-transmission.open-source-and-tunnel-governance-guard-result.v2');
  assert.equal(payload.result, 'pass');
  assert.equal(payload.policyStatus, 'APPROVED');
  assert.equal(payload.blockingComponentCount, 0);
});

test('OSS governance guard rejects stale no-OSS policy shape', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-oss-governance-fail-'));
  const fixturePath = join(workspace, 'disposition.json');
  try {
    await writeFile(fixturePath, JSON.stringify({
      schemaVersion: 1,
      policyId: 'ST-NO-OSS-001',
      policyStatus: 'APPROVED',
      scope: {
        productionRuntime: 'PROHIBITED',
      },
      releaseRule: 'All production components require retained approval evidence.',
      components: [{
        id: 'OSS-001',
        category: 'vpn',
        current: 'superseded component',
        locations: ['legacy/'],
        disposition: 'REPLACED_VERIFIED',
        target: 'approved proprietary replacement',
        closureEvidence: ['license', 'SBOM', 'acceptance report'],
      }],
    }), 'utf8');

    const result = runGuard({
      SECURE_TRANSMISSION_NO_OSS_DISPOSITION_PATH: fixturePath,
    });
    assert.notEqual(result.status, 0);
    const payload = JSON.parse(result.stderr);
    assert.equal(payload.kind, 'secure-transmission.open-source-and-tunnel-governance-guard-result.v2');
    assert.ok(payload.failures.some((failure) => failure.includes('schemaVersion must be 2')));
    assert.ok(payload.failures.some((failure) => failure.includes('policyId must be ST-OSS-GOV-001')));
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

test('OSS governance guard rejects pending scope and incomplete evidence', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-oss-governance-incomplete-'));
  const fixturePath = join(workspace, 'disposition.json');
  try {
    await writeFile(fixturePath, JSON.stringify({
      schemaVersion: 2,
      policyId: 'ST-OSS-GOV-001',
      policyStatus: 'APPROVED',
      decision: 'OpenVPN is not the production tunnel.',
      scope: {
        productionTunnel: 'PENDING_PURCHASER_DECISION',
        openVpnProductionPath: 'prohibited',
      },
      releaseRule: 'strongSwan is allowed but OpenVPN UDP 1194 is blocked.',
      components: [{
        id: 'TUNNEL-001',
        category: 'vpn',
        current: 'legacy OpenVPN',
        disposition: 'RETIRED_FROM_PRODUCTION',
        target: 'strongSwan',
        closureEvidence: ['license'],
      }],
    }), 'utf8');

    const result = runGuard({
      SECURE_TRANSMISSION_NO_OSS_DISPOSITION_PATH: fixturePath,
    });
    assert.notEqual(result.status, 0);
    const payload = JSON.parse(result.stderr);
    assert.ok(payload.failures.some((failure) => failure.includes('productionTunnel')));
    assert.ok(payload.failures.some((failure) => failure.includes('three closure evidence')));
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

function runGuard(extraEnv = {}) {
  return spawnSync(process.execPath, [guardPath], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      ...extraEnv,
    },
    encoding: 'utf8',
    maxBuffer: 4 * 1024 * 1024,
  });
}
