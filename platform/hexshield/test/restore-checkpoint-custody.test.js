import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const scriptPath = new URL("../scripts/qa/restore-checkpoint-custody.mjs", import.meta.url);
const scriptText = await readFile(scriptPath, "utf8");

test("restore checkpoint custody gate is wired as a public command", async () => {
  const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));

  assert.equal(
    packageJson.scripts["qa:restore:checkpoint-custody"],
    "node scripts/qa/restore-checkpoint-custody.mjs",
  );
});

test("restore checkpoint custody gate validates operations signoff boundaries", () => {
  assert.match(scriptText, /operations_signoff: operationsSignoffResult/);
  assert.match(scriptText, /approval_decision must remain pending/);
  assert.match(scriptText, /release and evidence binding must remain pending/);
  assert.match(scriptText, /image_digests must remain empty until operations approval/);
  assert.match(scriptText, /signature_or_approval_reference must remain pending/);
  assert.match(scriptText, /production_ready_claimed:\s*false/);
  assert.match(scriptText, /production_custody_approved:\s*false/);
});

test("restore checkpoint custody passes with operations signoff pending", async () => {
  const { stdout } = await execFileAsync("npm", ["run", "qa:restore:checkpoint-custody"], {
    cwd: repoRoot,
    maxBuffer: 10 * 1024 * 1024,
  });
  const result = JSON.parse(stdout.slice(stdout.indexOf("{")));

  assert.equal(result.classification, "RESTORE_CHECKPOINT_CUSTODY_LOCAL_GATE_PASSED_WITH_EXTERNAL_GATES");
  assert.equal(result.production_ready_claimed, false);
  assert.equal(result.production_custody_approved, false);
  assert.equal(result.operations_signoff.status, "PENDING_HUMAN_APPROVAL");
  assert.equal(result.operations_signoff.approved, false);
  assert.equal(result.operations_signoff.production_ready_claimed, false);
  assert.equal(result.restore_security_domain_recovery_validated, true);
  assert.deepEqual(result.recovery_scenario_failures, []);
  assert.ok(result.recovery_scenario_results.some((scenario) =>
    scenario.id === "matching revoked certificate digest fails closed" &&
    scenario.result.reason === "RESTORE_CERTIFICATE_REVOKED"));
  assert.ok(result.recovery_scenario_results.some((scenario) =>
    scenario.id === "matching retired trust-bundle digest fails closed" &&
    scenario.result.reason === "RESTORE_TRUST_BUNDLE_RETIRED"));
  assert.ok(result.recovery_scenario_results.some((scenario) =>
    scenario.id === "matching stale policy-bundle digest fails closed" &&
    scenario.result.reason === "RESTORE_POLICY_BUNDLE_STALE"));
});

test("restore checkpoint custody rejects invented operations approval details", async () => {
  const fixtureDir = await mkdtemp(join(repoRoot, ".tmp-hexshield-operations-signoff-"));
  const signoffPath = join(fixtureDir, "operations-signoff.json");
  const original = JSON.parse(
    await readFile(new URL("../evidence/approvals/operations-signoff.json", import.meta.url), "utf8"),
  );
  const edited = {
    ...original,
    approval_decision: "APPROVED",
    approved: true,
    production_ready_claimed: true,
    release_commit: "0123456789abcdef0123456789abcdef01234567",
    image_digests: ["sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
    evidence_bundle_hash: "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
    approver_name: "operations-reviewer",
    approval_date: "2026-08-01T00:00:00Z",
    expiry_or_review_date: "2099-08-01T00:00:00Z",
    signature_or_approval_reference: "OPERATIONS-APPROVAL-REF",
  };

  try {
    await writeFile(signoffPath, `${JSON.stringify(edited, null, 2)}\n`);

    await assert.rejects(
      execFileAsync(process.execPath, [scriptPath.pathname], {
        cwd: repoRoot,
        env: {
          ...process.env,
          HEXSHIELD_RESTORE_OPERATIONS_SIGNOFF_PATH: signoffPath,
        },
        maxBuffer: 10 * 1024 * 1024,
      }),
      (error) => {
        assert.equal(error.code, 1);
        const result = JSON.parse(error.stdout.slice(error.stdout.indexOf("{")));

        assert.equal(result.classification, "RESTORE_CHECKPOINT_CUSTODY_LOCAL_GATE_FAILED");
        assert.equal(result.operations_signoff.ok, false);
        assert.ok(result.operations_signoff.issues.some((issue) => /approved/.test(issue)));
        assert.ok(result.operations_signoff.issues.some((issue) => /approval_decision/.test(issue)));
        assert.ok(result.operations_signoff.issues.some((issue) => /production readiness/.test(issue)));
        assert.ok(result.operations_signoff.issues.some((issue) => /release and evidence/.test(issue)));
        assert.ok(result.operations_signoff.issues.some((issue) => /image_digests/.test(issue)));
        assert.ok(result.operations_signoff.issues.some((issue) => /approver_name/.test(issue)));
        assert.ok(result.operations_signoff.issues.some((issue) => /approval dates/.test(issue)));
        assert.ok(result.operations_signoff.issues.some((issue) => /signature_or_approval_reference/.test(issue)));
        assert.doesNotMatch(error.stdout, /OPERATIONS-APPROVAL-REF/);
        assert.doesNotMatch(error.stdout, /operations-reviewer/);
        return true;
      },
    );
  } finally {
    await rm(fixtureDir, { force: true, recursive: true });
  }
});
