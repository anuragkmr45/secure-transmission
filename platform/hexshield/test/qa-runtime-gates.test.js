import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const restoreGatePath = new URL("../scripts/qa/restore-runtime-gate.mjs", import.meta.url);
const restoreCheckpointCustodyPath = new URL(
  "../scripts/qa/restore-checkpoint-custody.mjs",
  import.meta.url,
);
const workerGatePath = new URL("../scripts/qa/worker-runtime-gate.mjs", import.meta.url);

test("QA PostgreSQL runtime gates keep a pinned default and allow air-gapped image overrides", async () => {
  const restoreGate = await readFile(restoreGatePath, "utf8");
  const workerGate = await readFile(workerGatePath, "utf8");

  for (const source of [restoreGate, workerGate]) {
    assert.match(
      source,
      /postgres:16-alpine@sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777/,
    );
    assert.match(source, /HEXSHIELD_QA_POSTGRES_IMAGE/);
    assert.match(source, /defaultPostgresImage/);
    assert.match(source, /sensitive_connection_details_withheld:\s*true/);
    assert.match(source, /postgres:\/\/REDACTED/);
  }

  assert.match(restoreGate, /HEXSHIELD_RESTORE_POSTGRES_IMAGE/);
  assert.match(workerGate, /HEXSHIELD_WORKER_POSTGRES_IMAGE/);
});

test("restore checkpoint custody QA gate preserves production approval boundaries", async () => {
  const source = await readFile(restoreCheckpointCustodyPath, "utf8");

  assert.match(source, /RESTORE_CHECKPOINT_CUSTODY_LOCAL_GATE_PASSED_WITH_EXTERNAL_GATES/);
  assert.match(source, /production_custody_approved:\s*false/);
  assert.match(source, /contains_production_hardware_custody_evidence:\s*false/);
  assert.match(source, /production_checkpoint_without_approval_failed_closed/);
  assert.match(source, /production_audit_checkpoint_key_custody_approval/);
  assert.match(source, /SOFTHSM_FIXTURE_NOT_PRODUCTION_CUSTODY/);
});
