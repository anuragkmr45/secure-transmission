import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const scriptText = await readFile(new URL("../scripts/qa/key-custody-qualification.mjs", import.meta.url), "utf8");

test("key custody qualification keeps production approval pending", async () => {
  const { stdout } = await execFileAsync("npm", ["run", "qa:key-custody"], {
    cwd: repoRoot,
    maxBuffer: 10 * 1024 * 1024,
  });
  const result = JSON.parse(stdout.slice(stdout.indexOf("{")));
  const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));

  assert.equal(packageJson.scripts["qa:key-custody"], "node scripts/qa/key-custody-qualification.mjs");
  assert.equal(result.classification, "LOCAL_CUSTODY_QUALIFICATION_PASSED_WITH_EXTERNAL_GATES");
  assert.equal(result.production_ready_claimed, false);
  assert.equal(result.production_custody_approved, false);
  assert.equal(result.contains_production_hardware_custody_evidence, false);
  assert.equal(result.local_software_gate_passed, true);
  assert.equal(result.m2_exit_gate_passed, false);
  assert.equal(result.approval_result.status, "PENDING_HUMAN_APPROVAL");
  assert.equal(result.approval_result.production_custody_approved, false);
  assert.equal(result.approval_result.production_ready_claimed, false);
});

test("key custody qualification includes fail-closed approval artifact checks", () => {
  assert.match(scriptText, /production_custody_approved must remain false/);
  assert.match(scriptText, /production provider details must remain pending/);
  assert.match(scriptText, /keys_covered must remain empty/);
  assert.match(scriptText, /security and operations approvers must remain pending/);
  assert.match(scriptText, /signature_or_approval_reference must remain pending/);
  assert.match(scriptText, /docker-secret production reference rejects missing custody audit event/);
  assert.match(scriptText, /hsm production provider rejects missing custody audit event/);
  assert.match(scriptText, /HEXSHIELD_KEY_CUSTODY_APPROVAL_PATH/);
});

test("key custody qualification rejects invented production approval evidence", async () => {
  const fixtureDir = await mkdtemp(join(repoRoot, ".tmp-hexshield-key-custody-approval-"));
  const approvalPath = join(fixtureDir, "key-custody-approval.json");
  const original = JSON.parse(
    await readFile(new URL("../evidence/approvals/key-custody-approval.json", import.meta.url), "utf8"),
  );
  const edited = {
    ...original,
    production_custody_approved: true,
    production_ready_claimed: true,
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
    await writeFile(approvalPath, `${JSON.stringify(edited, null, 2)}\n`);

    await assert.rejects(
      execFileAsync("npm", ["run", "qa:key-custody"], {
        cwd: repoRoot,
        env: {
          ...process.env,
          HEXSHIELD_KEY_CUSTODY_APPROVAL_PATH: approvalPath,
        },
        maxBuffer: 10 * 1024 * 1024,
      }),
      (error) => {
        assert.equal(error.code, 1);
        const result = JSON.parse(error.stdout.slice(error.stdout.indexOf("{")));

        assert.equal(result.classification, "LOCAL_CUSTODY_QUALIFICATION_FAILED");
        assert.equal(result.approval_result.ok, false);
        assert.ok(result.approval_result.issues.some((issue) => /production_custody_approved/.test(issue)));
        assert.ok(result.approval_result.issues.some((issue) => /production readiness/.test(issue)));
        assert.ok(result.approval_result.issues.some((issue) => /provider details/.test(issue)));
        assert.ok(result.approval_result.issues.some((issue) => /keys_covered/.test(issue)));
        assert.ok(result.approval_result.issues.some((issue) => /approvers/.test(issue)));
        assert.ok(result.approval_result.issues.some((issue) => /approval dates/.test(issue)));
        assert.ok(result.approval_result.issues.some((issue) => /signature_or_approval_reference/.test(issue)));
        assert.doesNotMatch(error.stdout, /CUSTODY-APPROVAL-REF/);
        assert.doesNotMatch(error.stdout, /security-reviewer/);
        return true;
      },
    );
  } finally {
    await rm(fixtureDir, { force: true, recursive: true });
  }
});
