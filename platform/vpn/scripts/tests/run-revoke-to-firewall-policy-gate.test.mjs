import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptUrl = new URL('../assurance/run-revoke-to-firewall-policy-gate.mjs', import.meta.url);
const scriptPath = fileURLToPath(scriptUrl);

test('revoke-to-firewall policy gate emits signed-generation removal evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-revoke-firewall-'));
  const evidenceFile = join(directory, 'evidence.json');
  try {
    const { stdout } = await execFileAsync(
      process.execPath,
      [scriptPath],
      {
        env: {
          ...process.env,
          REVOKE_TO_FIREWALL_SESSIONS: '4',
          REVOKE_TO_FIREWALL_THRESHOLD_MS: '5000',
          REVOKE_TO_FIREWALL_EVIDENCE_FILE: evidenceFile,
        },
      },
    );
    const printed = JSON.parse(stdout);
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));

    assert.equal(evidence.kind, 'secure-transmission.revoke-to-firewall-policy-result.v1');
    assert.equal(evidence.result, 'pass');
    assert.equal(evidence.admin_operation, 'application_policy_removed');
    assert.equal(evidence.target_sessions, 4);
    assert.equal(evidence.initial_generation, 10);
    assert.equal(evidence.post_revoke_generation, 11);
    assert.notEqual(evidence.initial_payload_sha256, evidence.post_revoke_payload_sha256);
    assert.equal(evidence.applied_policy_payload_sha256, evidence.post_revoke_payload_sha256);
    assert.equal(evidence.initial_tuple_count, 8);
    assert.equal(evidence.retained_tuple_count, 4);
    assert.equal(evidence.removed_tuple_count, 4);
    assert.equal(evidence.conntrack_deletes, 4);
    assert.equal(evidence.deleted_only_revoked_tuples, true);
    assert.equal(evidence.stale_policy_replay_status, 'rejected');
    assert.equal(evidence.stale_policy_replay_code, 'REPLAY_ERROR');
    assert.equal(evidence.final_generation, 11);
    assert.equal(evidence.final_tuple_count, 4);
    assert.equal(evidence.pending_conntrack_deletes, 0);
    assert.equal(printed.evidence_file, evidenceFile);
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('revoke-to-firewall policy gate defaults to a 300-session acceptance target', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /REVOKE_TO_FIREWALL_SESSIONS', 300/u);
  assert.match(source, /REVOKE_TO_FIREWALL_THRESHOLD_MS', 5000/u);
  assert.match(source, /secure-transmission\.revoke-to-firewall-policy-result\.v1/u);
  assert.match(source, /staleReplay\.code === 'REPLAY_ERROR'/u);
});
