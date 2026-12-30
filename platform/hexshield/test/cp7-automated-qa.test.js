import { readFile } from "node:fs/promises";
import test from "node:test";
import assert from "node:assert/strict";

const packagePath = new URL("../package.json", import.meta.url);
const secretScanPath = new URL("../scripts/secret-scan.js", import.meta.url);
const smokePath = new URL("../scripts/cp7/automated-qa-smoke.mjs", import.meta.url);

test("CP7 automated QA smoke aggregates local gates without claiming QA_FULL", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const secretScan = await readFile(secretScanPath, "utf8");
  const smoke = await readFile(smokePath, "utf8");

  assert.equal(packageJson.scripts["cp7:automated-qa-smoke"], "node scripts/cp7/automated-qa-smoke.mjs");
  assert.match(secretScan, /scripts\/cp7\/automated-qa-smoke\.mjs/);
  assert.match(smoke, /dashboard_accessibility_fixture/);
  assert.match(smoke, /dashboard_workflow_fixture/);
  assert.match(smoke, /identity_auth_policy_api/);
  assert.match(smoke, /runtime_policy_api/);
  assert.match(smoke, /identity_dashboard_api/);
  assert.match(smoke, /failure_regression/);
  assert.match(smoke, /release_regression/);
  assert.match(smoke, /HEXSHIELD_DASHBOARD_FIXTURE:\s*"true"/);
  assert.match(smoke, /contains_automated_qa_evidence:\s*true/);
  assert.match(smoke, /contains_dashboard_workflow_evidence:\s*true/);
  assert.match(smoke, /contains_accessibility_evidence:\s*true/);
  assert.match(smoke, /contains_live_hexdns_evidence:\s*false/);
  assert.match(smoke, /contains_human_qa_signoff:\s*false/);
  assert.match(smoke, /production_ready_claimed:\s*false/);
  assert.match(smoke, /qa_full_claimed:\s*false/);
  assert.match(smoke, /QA_SIGNOFF_PENDING/);
  assert.match(smoke, /BLOCKED_EXTERNAL/);
  assert.doesNotMatch(smoke, /Authorization|Bearer|client_secret|password\s*[:=]|private_key|raw_dns01/i);
});
