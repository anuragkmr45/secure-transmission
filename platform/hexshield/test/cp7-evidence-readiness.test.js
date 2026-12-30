import { readFile } from "node:fs/promises";
import test from "node:test";
import assert from "node:assert/strict";

const packagePath = new URL("../package.json", import.meta.url);
const secretScanPath = new URL("../scripts/secret-scan.js", import.meta.url);
const smokePath = new URL("../scripts/cp7/evidence-readiness-smoke.mjs", import.meta.url);
const trackerValidatePath = new URL("../scripts/tracker/validate.mjs", import.meta.url);

test("CP7 evidence readiness smoke enforces manifest flags and external gates", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const secretScan = await readFile(secretScanPath, "utf8");
  const smoke = await readFile(smokePath, "utf8");
  const trackerValidate = await readFile(trackerValidatePath, "utf8");

  assert.equal(packageJson.scripts["cp7:evidence-readiness-smoke"], "node scripts/cp7/evidence-readiness-smoke.mjs");
  assert.match(secretScan, /scripts\/cp7\/evidence-readiness-smoke\.mjs/);
  assert.match(trackerValidate, /REQUIRED_MANIFEST_FLAGS/);
  assert.match(trackerValidate, /contains_manual_dns_verification/);
  assert.match(trackerValidate, /contains_human_uat_signoff/);
  assert.match(trackerValidate, /contains_production_hardware_custody_evidence/);
  assert.match(trackerValidate, /fixture evidence cannot also be live HexDNS evidence/);
  assert.match(trackerValidate, /QA_FULL evidence manifest requires human QA signoff/);
  assert.match(trackerValidate, /commit reference.*does not exist/);
  assert.match(trackerValidate, /referenced evidence path.*does not exist/);
  assert.match(trackerValidate, /HexDNS current-state snapshot commit disagrees/);
  assert.match(smoke, /feature_manifest_evidence_flags/);
  assert.match(smoke, /manual_dns_evidence_boundary/);
  assert.match(smoke, /human_uat_and_custody_boundary/);
  assert.match(smoke, /production_ready_claim_guard/);
  assert.match(smoke, /BLOCKED_EXTERNAL/);
  assert.match(smoke, /QA_SIGNOFF_PENDING/);
  assert.match(smoke, /contains_live_hexdns_evidence:\s*liveHexDnsManifests\.length > 0/);
  assert.match(smoke, /contains_human_qa_signoff:\s*humanSignoffManifests\.length > 0/);
  assert.match(smoke, /contains_manual_dns_verification:\s*manualDnsManifests\.length > 0/);
  assert.match(smoke, /contains_human_uat_signoff:\s*humanUatManifests\.length > 0/);
  assert.match(smoke, /production_ready_claimed:\s*false/);
  assert.match(smoke, /qa_full_claimed:\s*false/);
  assert.doesNotMatch(smoke, /Authorization|Bearer|client_secret|password\s*[:=]|private_key|raw_dns01/i);
});
