import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const packagePath = new URL("../package.json", import.meta.url);
const scriptPath = new URL("../scripts/qa/isolated-public-qa.mjs", import.meta.url);
const secretScanPath = new URL("../scripts/secret-scan.js", import.meta.url);

test("M3 isolated public QA runner enforces committed-source public-interface boundaries", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const script = await readFile(scriptPath, "utf8");
  const secretScan = await readFile(secretScanPath, "utf8");

  assert.equal(
    packageJson.scripts["qa:m3:isolated-public"],
    "node scripts/qa/isolated-public-qa.mjs",
  );
  assert.match(secretScan, /scripts\/qa\/isolated-public-qa\.mjs/);
  assert.match(script, /FAILED_CLEAN_SOURCE_PRECHECK/);
  assert.match(script, /git_status_short/);
  assert.match(script, /"git", \["archive"/);
  assert.match(script, /source_archive_sha256/);
  assert.match(script, /source_archive_retained:\s*false/);
  assert.match(script, /HEXSHIELD_M3_QA_EVIDENCE_PATH/);
  assert.match(script, /evidence\/execution\//);
  assert.match(script, /writes_separate_qa_evidence:\s*Boolean\(evidencePath\)/);
  assert.match(script, /sanitizeReport\(report\)/);
  assert.match(script, /JSON\.stringify\(sanitizeReport/);
  assert.match(script, /JSON\.stringify\(sanitizeReport\(report\), null, 2\)/);
  assert.match(script, /client_secret\|password\|token\|secret\|private_key/);
  assert.ok(script.includes('\\"$1\\":\\"[REDACTED]\\"'));
  assert.match(script, /committed_source_build/);
  assert.match(script, /public_api_sequence/);
  assert.match(script, /frontend_public_handoff/);
  assert.match(script, /dashboard_accessibility_and_failure_ux/);
  assert.match(script, /human_qa_readiness/);
  assert.match(script, /uat_readiness/);
  assert.match(script, /evidence_readiness/);
  assert.match(script, /production_gate_preflight/);
  assert.match(script, /DONE_AUTOMATED_QA/);
  assert.match(script, /PENDING_INDEPENDENT_QA/);
  assert.match(script, /contains_human_qa_signoff:\s*false/);
  assert.match(script, /contains_human_uat_signoff:\s*false/);
  assert.match(script, /contains_live_hexdns_evidence:\s*false/);
  assert.match(script, /production_ready_claimed:\s*false/);
  assert.match(script, /qa_full_claimed:\s*false/);
  assert.match(script, /public_interface_only:\s*true/);
  assert.match(script, /imported_internal_modules:\s*false/);
  assert.doesNotMatch(script, /A-Za-z0-9_-\]\{32,/);
  assert.doesNotMatch(script, /from "\.\.\/\.\.\/internal\//);
});
