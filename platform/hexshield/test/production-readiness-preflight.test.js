import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const scriptText = await readFile(
  new URL("../scripts/qa/production-readiness-preflight.mjs", import.meta.url),
  "utf8",
);

test("production preflight passes with external production gates still pending", async () => {
  const { stdout } = await execFileAsync("npm", ["run", "qa:production:preflight"], {
    cwd: repoRoot,
    maxBuffer: 10 * 1024 * 1024,
  });
  const result = JSON.parse(stdout.slice(stdout.indexOf("{")));
  const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));

  assert.equal(packageJson.scripts["qa:production:preflight"], "node scripts/qa/production-readiness-preflight.mjs");
  assert.equal(result.classification, "PASSED");
  assert.equal(result.production_ready_claimed, false);
  assert.equal(result.production_gate_eligible, false);
  assert.equal(result.contains_live_hexdns_evidence, false);
  assert.equal(result.contains_human_qa_signoff, false);
  assert.equal(result.contains_production_hardware_custody_evidence, false);
  assert.ok(result.external_gates.some((gate) => gate.gate === "production_key_custody_approval"));
});

test("production preflight includes fail-closed evidence and custody approval checks", () => {
  assert.match(scriptText, /production readiness or approval must not be claimed/);
  assert.match(scriptText, /human QA\/UAT signoff must not be invented/);
  assert.match(scriptText, /production live HexDNS evidence must not be claimed by preflight/);
  assert.match(scriptText, /production hardware custody evidence must not be claimed by preflight/);
  assert.match(scriptText, /production custody provider details must remain pending/);
  assert.match(scriptText, /production custody signature_or_approval_reference must remain pending/);
  assert.match(scriptText, /HEXSHIELD_PRODUCTION_PREFLIGHT_PROD_QA_PATH/);
  assert.match(scriptText, /HEXSHIELD_PRODUCTION_PREFLIGHT_KEY_CUSTODY_PATH/);
});

test("production preflight rejects invented production and custody approval evidence", async () => {
  const fixtureDir = await mkdtemp(join(repoRoot, ".tmp-hexshield-production-preflight-"));
  const featurePath = join(fixtureDir, "PROD-QA-001.json");
  const custodyPath = join(fixtureDir, "key-custody-approval.json");
  const originalFeature = JSON.parse(await readFile(new URL("../evidence/features/PROD-QA-001.json", import.meta.url), "utf8"));
  const originalCustody = JSON.parse(
    await readFile(new URL("../evidence/approvals/key-custody-approval.json", import.meta.url), "utf8"),
  );
  const editedFeature = {
    ...originalFeature,
    production_gate_eligible: true,
    production_ready_claimed: true,
    contains_human_qa_signoff: true,
    contains_human_uat_signoff: true,
    contains_live_hexdns_evidence: true,
    contains_production_hardware_custody_evidence: true,
    evidence_safety: {
      ...originalFeature.evidence_safety,
      human_signoff_invented: true,
      production_readiness_claimed: true,
    },
  };
  const editedCustody = {
    ...originalCustody,
    production_custody_approved: true,
    provider: "hsm",
    hardware_or_software_model: "approved-hsm-model",
    firmware_or_version: "1.2.3",
    environment: "production",
    keys_covered: ["release-signing"],
    security_approver: "security-reviewer",
    operations_approver: "operations-reviewer",
    approval_date: "2026-08-01T00:00:00Z",
    expiry_or_review_date: "2099-08-01T00:00:00Z",
    signature_or_approval_reference: "CUSTODY-APPROVAL-REF",
  };

  try {
    await writeFile(featurePath, `${JSON.stringify(editedFeature, null, 2)}\n`);
    await writeFile(custodyPath, `${JSON.stringify(editedCustody, null, 2)}\n`);

    await assert.rejects(
      execFileAsync("npm", ["run", "qa:production:preflight"], {
        cwd: repoRoot,
        env: {
          ...process.env,
          HEXSHIELD_PRODUCTION_PREFLIGHT_PROD_QA_PATH: featurePath,
          HEXSHIELD_PRODUCTION_PREFLIGHT_KEY_CUSTODY_PATH: custodyPath,
        },
        maxBuffer: 10 * 1024 * 1024,
      }),
      (error) => {
        assert.equal(error.code, 1);
        const result = JSON.parse(error.stdout.slice(error.stdout.indexOf("{")));
        const feature = result.evidence_results.find((item) => item.path.endsWith("PROD-QA-001.json"));
        const custody = result.evidence_results.find((item) =>
          item.path.endsWith("key-custody-approval.json"));

        assert.equal(result.classification, "FAILED");
        assert.ok(feature.issues.some((issue) => /production_gate_eligible/.test(issue)));
        assert.ok(feature.issues.some((issue) => /production readiness or approval/.test(issue)));
        assert.ok(feature.issues.some((issue) => /human QA\/UAT/.test(issue)));
        assert.ok(feature.issues.some((issue) => /live HexDNS/.test(issue)));
        assert.ok(feature.issues.some((issue) => /production hardware custody/.test(issue)));
        assert.ok(feature.issues.some((issue) => /evidence_safety.human_signoff_invented/.test(issue)));
        assert.ok(custody.issues.some((issue) => /production_custody_approved/.test(issue)));
        assert.ok(custody.issues.some((issue) => /provider details/.test(issue)));
        assert.ok(custody.issues.some((issue) => /keys_covered/.test(issue)));
        assert.ok(custody.issues.some((issue) => /approvers/.test(issue)));
        assert.ok(custody.issues.some((issue) => /approval dates/.test(issue)));
        assert.ok(custody.issues.some((issue) => /signature_or_approval_reference/.test(issue)));
        assert.doesNotMatch(error.stdout, /CUSTODY-APPROVAL-REF/);
        assert.doesNotMatch(error.stdout, /security-reviewer/);
        return true;
      },
    );
  } finally {
    await rm(fixtureDir, { force: true, recursive: true });
  }
});
