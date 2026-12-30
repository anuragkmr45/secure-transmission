import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const scriptPath = "scripts/qa/envoy-advisory-retest.mjs";
const packageJsonPath = new URL("../package.json", import.meta.url);

test("Envoy advisory retest command is published for operators", async () => {
  const packageJson = JSON.parse(await readFile(packageJsonPath, "utf8"));
  assert.equal(
    packageJson.scripts["qa:envoy-advisory:retest"],
    "node scripts/qa/envoy-advisory-retest.mjs",
  );
});

test("Envoy advisory retest dry run keeps external closure gates explicit", async () => {
  const { stdout } = await execFileAsync("node", [scriptPath, "--dry-run"], {
    cwd: repoRoot,
  });
  const summary = JSON.parse(stdout);

  assert.equal(summary.ok, true);
  assert.equal(summary.classification, "DRY_RUN");
  assert.equal(summary.independent_qa_claimed, false);
  assert.equal(summary.contains_secret_material, false);
  assert.equal(summary.runtime_embedded_nul_gate.required_for_finding_closure, true);
  assert.equal(summary.runtime_embedded_nul_gate.executed_by_this_gate, false);
  assert.deepEqual(
    summary.checks.map((check) => check.id),
    [
      "static_advisory_gate",
      "static_gate_negative_tests",
      "local_image_present",
      "patched_binary_version",
    ],
  );
});
