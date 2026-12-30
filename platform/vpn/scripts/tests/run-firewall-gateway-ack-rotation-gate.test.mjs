import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/run-firewall-gateway-ack-rotation-gate.mjs', import.meta.url));

test('firewall/gateway ACK rotation gate emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-fw-gw-ack-rotation-'));
  const evidenceFile = join(directory, 'evidence.json');
  try {
    const { stdout } = await execFileAsync(
      process.execPath,
      [scriptPath],
      {
        env: {
          ...process.env,
          FIREWALL_GATEWAY_ACK_ROTATION_EVIDENCE_FILE: evidenceFile,
        },
      },
    );
    const printed = JSON.parse(stdout);
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));

    assert.equal(evidence.kind, 'secure-transmission.firewall-gateway-ack-rotation-result.v1');
    assert.equal(evidence.result, 'pass');
    assert.equal(evidence.old_key_id, 'firewall-ack-a');
    assert.equal(evidence.new_key_id, 'firewall-ack-b');
    assert.equal(evidence.policy_epoch, 42);
    assert.equal(evidence.old_key_overlap_status, 'applied');
    assert.equal(evidence.new_key_overlap_status, 'applied');
    assert.equal(evidence.retired_old_key_status, 'rejected');
    assert.equal(evidence.retired_old_key_code, 'INVALID_FIREWALL_APPLY_ACKNOWLEDGEMENT');
    assert.match(evidence.retired_old_key_message, /not currently trusted/u);
    assert.equal(printed.evidence_file, evidenceFile);
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('firewall/gateway ACK rotation gate uses both real components', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /ApplyAcknowledgementPublisher/u);
  assert.match(source, /PolicyAcknowledgementReader/u);
  assert.match(source, /validateApplyAcknowledgementKeyring/u);
  assert.match(source, /appliedPolicyEpoch:\s+policyEpoch/u);
  assert.match(source, /policyEpoch,\s*\n\s*policyPayloadSha256/u);
  assert.match(source, /secure-transmission\.firewall-gateway-ack-rotation-result\.v1/u);
  assert.match(source, /retired_old_key_status/u);
});
