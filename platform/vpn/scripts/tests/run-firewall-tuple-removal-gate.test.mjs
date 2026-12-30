import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptUrl = new URL('../assurance/run-firewall-tuple-removal-gate.mjs', import.meta.url);
const scriptPath = fileURLToPath(scriptUrl);

test('firewall tuple-removal gate emits bounded machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-firewall-removal-'));
  const evidenceFile = join(directory, 'evidence.json');
  try {
    const { stdout } = await execFileAsync(
      process.execPath,
      [scriptPath],
      {
        env: {
          ...process.env,
          FIREWALL_TUPLE_REMOVAL_SESSIONS: '4',
          FIREWALL_TUPLE_REMOVAL_THRESHOLD_MS: '5000',
          FIREWALL_TUPLE_REMOVAL_EVIDENCE_FILE: evidenceFile,
        },
      },
    );
    const printed = JSON.parse(stdout);
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));

    assert.equal(evidence.kind, 'secure-transmission.firewall-tuple-removal-result.v1');
    assert.equal(evidence.result, 'pass');
    assert.equal(evidence.target_sessions, 4);
    assert.equal(evidence.initial_tuple_count, 8);
    assert.equal(evidence.retained_tuple_count, 4);
    assert.equal(evidence.removed_tuple_count, 4);
    assert.equal(evidence.conntrack_deletes, 4);
    assert.equal(evidence.deleted_only_removed_tuples, true);
    assert.equal(evidence.final_generation, 2);
    assert.equal(evidence.final_tuple_count, 4);
    assert.equal(evidence.pending_conntrack_deletes, 0);
    assert.equal(printed.evidence_file, evidenceFile);
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('firewall tuple-removal gate defaults to a 300-session production-oriented target', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /FIREWALL_TUPLE_REMOVAL_SESSIONS', 300/u);
  assert.match(source, /FIREWALL_TUPLE_REMOVAL_THRESHOLD_MS', 5000/u);
  assert.match(source, /secure-transmission\.firewall-tuple-removal-result\.v1/u);
});
