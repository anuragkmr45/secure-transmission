import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const scriptText = await readFile(
  new URL("../scripts/qa/release-candidate-technical-gate.mjs", import.meta.url),
  "utf8",
);

test("M4 RC technical gate is wired as a public command", async () => {
  const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));

  assert.equal(
    packageJson.scripts["qa:m4:rc-technical"],
    "node scripts/qa/release-candidate-technical-gate.mjs",
  );
});

test("M4 RC technical gate preserves external and human release boundaries", () => {
  assert.match(scriptText, /release_candidate_created:\s*false/);
  assert.match(scriptText, /release_candidate_claimed:\s*false/);
  assert.match(scriptText, /production_approved:\s*false/);
  assert.match(scriptText, /production_ready_claimed:\s*false/);
  assert.match(scriptText, /qa_full_claimed:\s*false/);
  assert.match(scriptText, /contains_live_hexdns_evidence:\s*false/);
  assert.match(scriptText, /contains_human_qa_signoff:\s*false/);
  assert.match(scriptText, /contains_production_hardware_custody_evidence:\s*false/);
  assert.match(scriptText, /production_gate_eligible:\s*false/);
  assert.match(scriptText, /production_topology_load/);
  assert.match(scriptText, /production_release_signing/);
  assert.match(scriptText, /human_approvals/);
  assert.match(scriptText, /clean_required_for_rc_technical_evidence:\s*true/);
  assert.match(scriptText, /benchmark_evidence_bound_to_commit/);
  assert.match(scriptText, /M4_LOCAL_RC_TECHNICAL_GATE_FAILED_DIRTY_WORKTREE/);
  assert.match(scriptText, /worktreeClean === true/);
  assert.ok(scriptText.includes("evidence/execution/"));
});
