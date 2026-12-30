import { readFile } from "node:fs/promises";
import test from "node:test";
import assert from "node:assert/strict";

const packagePath = new URL("../package.json", import.meta.url);
const secretScanPath = new URL("../scripts/secret-scan.js", import.meta.url);
const smokePath = new URL("../scripts/cp6/release-regression-smoke.mjs", import.meta.url);
const failureSmokePath = new URL("../scripts/cp6/failure-regression-smoke.mjs", import.meta.url);

test("CP6 release regression gate exposes local automated checks without QA_FULL", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const secretScan = await readFile(secretScanPath, "utf8");
  const smoke = await readFile(smokePath, "utf8");

  assert.equal(packageJson.scripts["cp6:release-regression-smoke"], "node scripts/cp6/release-regression-smoke.mjs");
  assert.match(secretScan, /scripts\/cp6\/release-regression-smoke\.mjs/);
  assert.match(smoke, /unit_regression/);
  assert.match(smoke, /npm", args: \["test"\]/);
  assert.match(smoke, /build_lint/);
  assert.match(smoke, /secret_scan/);
  assert.match(smoke, /tracker_validate/);
  assert.match(smoke, /ga_readiness/);
  assert.match(smoke, /release_integrity/);
  assert.match(smoke, /failure_regression/);
  assert.match(smoke, /cp6:failure-regression-smoke/);
  assert.match(smoke, /diff_check/);
  assert.match(smoke, /retired_dns_product_name_scan/);
  assert.match(smoke, /cleanup_dry_run/);
  assert.match(smoke, /temp_release_cleanup/);
  assert.match(smoke, /QA_SIGNOFF_PENDING/);
  assert.match(smoke, /BLOCKED_EXTERNAL/);
  assert.match(smoke, /contains_human_qa_signoff:\s*false/);
  assert.match(smoke, /production_ready_claimed:\s*false/);
  assert.match(smoke, /qa_full_claimed:\s*false/);
  assert.doesNotMatch(smoke, /Authorization|Bearer|client_secret|password\s*[:=]|private_key|raw_dns01/i);
});

test("CP6 failure regression gate groups fail-closed tests without QA_FULL", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const secretScan = await readFile(secretScanPath, "utf8");
  const smoke = await readFile(failureSmokePath, "utf8");

  assert.equal(packageJson.scripts["cp6:failure-regression-smoke"], "node scripts/cp6/failure-regression-smoke.mjs");
  assert.match(secretScan, /scripts\/cp6\/failure-regression-smoke\.mjs/);
  assert.match(smoke, /dns_and_dns01_failures/);
  assert.match(smoke, /gateway_backend_identity_failures/);
  assert.match(smoke, /identity_policy_failures/);
  assert.match(smoke, /certificate_lifecycle_failures/);
  assert.match(smoke, /release_integrity_failures/);
  assert.match(smoke, /contains_failure_regression_evidence:\s*true/);
  assert.match(smoke, /contains_automated_qa_evidence:\s*true/);
  assert.match(smoke, /contains_live_hexdns_evidence:\s*false/);
  assert.match(smoke, /contains_human_qa_signoff:\s*false/);
  assert.match(smoke, /production_ready_claimed:\s*false/);
  assert.match(smoke, /qa_full_claimed:\s*false/);
  assert.match(smoke, /BLOCKED_EXTERNAL/);
  assert.match(smoke, /QA_SIGNOFF_PENDING/);
  assert.doesNotMatch(smoke, /Authorization|Bearer|client_secret|password\s*[:=]|private_key|raw_dns01/i);
});
