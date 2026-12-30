import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const script = new URL('../assurance/run-gateway-revocation-latency-gate.mjs', import.meta.url);
const scriptPath = fileURLToPath(script);

test('gateway revocation latency gate emits bounded machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-gateway-revocation-'));
  const evidenceFile = join(directory, 'evidence.json');
  try {
    const { stdout } = await execFileAsync(
      process.execPath,
      [scriptPath],
      {
        env: {
          ...process.env,
          GATEWAY_REVOCATION_LATENCY_SESSIONS: '3',
          GATEWAY_REVOCATION_LATENCY_THRESHOLD_MS: '5000',
          GATEWAY_REVOCATION_LATENCY_EVIDENCE_FILE: evidenceFile,
        },
      },
    );
    const printed = JSON.parse(stdout);
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));

    assert.equal(evidence.kind, 'secure-transmission.gateway-revocation-latency-result.v1');
    assert.equal(evidence.result, 'pass');
    assert.equal(evidence.target_sessions, 3);
    assert.equal(evidence.killed_sessions, 3);
    assert.equal(evidence.terminating_sessions, 3);
    assert.equal(evidence.pending_broker_termination_after_revocation, 0);
    assert.equal(evidence.revocation_cursor, 3);
    assert.ok(evidence.policy_refreshes_after_revocation >= 1);
    assert.equal(printed.evidence_file, evidenceFile);
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('gateway revocation latency gate defaults to the 200-session demo target', async () => {
  const source = await readFile(script, 'utf8');
  assert.match(source, /GATEWAY_REVOCATION_LATENCY_SESSIONS', 200/u);
  assert.match(source, /GATEWAY_REVOCATION_LATENCY_THRESHOLD_MS', 5000/u);
  assert.match(source, /secure-transmission\.gateway-revocation-latency-result\.v1/u);
});

test('gateway revocation latency gate supports a 300-session acceptance target', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-gateway-revocation-300-'));
  const evidenceFile = join(directory, 'evidence.json');
  try {
    const { stdout } = await execFileAsync(
      process.execPath,
      [scriptPath],
      {
        env: {
          ...process.env,
          GATEWAY_REVOCATION_LATENCY_SESSIONS: '300',
          GATEWAY_REVOCATION_LATENCY_THRESHOLD_MS: '5000',
          GATEWAY_REVOCATION_LATENCY_EVIDENCE_FILE: evidenceFile,
        },
        maxBuffer: 1024 * 1024,
      },
    );
    const printed = JSON.parse(stdout);
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));

    assert.equal(evidence.result, 'pass');
    assert.equal(evidence.target_sessions, 300);
    assert.equal(evidence.killed_sessions, 300);
    assert.equal(evidence.terminating_sessions, 300);
    assert.equal(evidence.revocation_cursor, 300);
    assert.equal(evidence.pool_cidr, '10.64.0.0/23');
    assert.equal(evidence.pool_netmask, '255.255.254.0');
    assert.equal(printed.evidence_file, evidenceFile);
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});
