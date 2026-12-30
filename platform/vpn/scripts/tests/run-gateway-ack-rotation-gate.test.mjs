import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/run-gateway-ack-rotation-gate.mjs', import.meta.url));

test('gateway ACK rotation gate emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-gateway-ack-rotation-'));
  const evidenceFile = join(directory, 'evidence.json');
  try {
    const { stdout } = await execFileAsync(
      process.execPath,
      [scriptPath],
      {
        env: {
          ...process.env,
          GATEWAY_ACK_ROTATION_EVIDENCE_FILE: evidenceFile,
        },
      },
    );
    const printed = JSON.parse(stdout);
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));

    assert.equal(evidence.kind, 'secure-transmission.gateway-ack-rotation-result.v1');
    assert.equal(evidence.result, 'pass');
    assert.equal(evidence.old_key_id, 'firewall-ack-a');
    assert.equal(evidence.new_key_id, 'firewall-ack-b');
    assert.equal(evidence.retired_key_status, 'rejected');
    assert.equal(evidence.retired_key_error, 'not currently trusted');
    assert.equal(evidence.fail_closed_generation_coverage_status, 'rejected');
    assert.equal(
      evidence.fail_closed_generation_coverage_error,
      'does not cover the delivered policy generation',
    );
    assert.equal(evidence.fail_closed_runtime_heartbeat_status, 'unavailable');
    assert.equal(evidence.fail_closed_runtime_firewall_generation, 0);
    assert.equal(evidence.runtime_heartbeat_policy_epoch_status, 'reported');
    assert.equal(evidence.misbound_acknowledgement_reader_status, 'rejected');
    assert.equal(
      evidence.misbound_acknowledgement_reader_error,
      'FIREWALL_POLICY_ACKNOWLEDGEMENT_MISMATCH',
    );
    assert.equal(evidence.fail_closed_runtime_admission_status, 'denied');
    assert.equal(evidence.fail_closed_runtime_admission_reason, 'gateway_not_ready');
    assert.ok(evidence.source_checks.every((item) => item.passed));
    assert.equal(printed.evidence_file, evidenceFile);
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('gateway ACK rotation gate source locks rotation invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.gateway-ack-rotation-result\.v1/u);
  assert.match(source, /supports planned acknowledgement key rotation overlap while rejecting retired keys/u);
  assert.match(source, /firewall-ack-a/u);
  assert.match(source, /firewall-ack-b/u);
  assert.match(source, /not currently trusted/u);
  assert.match(source, /rejects fail-closed acknowledgements that do not cover the delivered generation/u);
  assert.match(source, /does not cover the delivered policy generation/u);
  assert.match(source, /gateway-agent\/test\/gateway-agent\.test\.mjs/u);
  assert.match(source, /fail-closed firewall acknowledgement reports unavailable and denies admission/u);
  assert.match(source, /gateway rejects misbound acknowledgement reader output/u);
  assert.match(source, /gateway runtime double-checks acknowledgement policy binding/u);
  assert.match(source, /FIREWALL_POLICY_ACKNOWLEDGEMENT_MISMATCH/u);
  assert.match(source, /runtime heartbeat publishes signed policy epoch/u);
  assert.match(source, /runtime_heartbeat_policy_epoch_status/u);
  assert.match(source, /misbound_acknowledgement_reader_status/u);
  assert.match(source, /fail_closed_runtime_admission_reason/u);
});
