import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const scriptText = await readFile(new URL("../scripts/qa/release-readiness.mjs", import.meta.url), "utf8");

test("M4 release readiness package stays pending without release or approval claims", async () => {
  const { stdout } = await execFileAsync("npm", ["run", "qa:m4:release-readiness"], {
    cwd: repoRoot,
    maxBuffer: 10 * 1024 * 1024,
  });
  const result = JSON.parse(stdout.slice(stdout.indexOf("{")));
  const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  const release = JSON.parse(await readFile(new URL("../evidence/release/release-candidate.json", import.meta.url), "utf8"));
  const performance = JSON.parse(await readFile(new URL("../evidence/performance/release-candidate-summary.json", import.meta.url), "utf8"));
  const qaSignoff = JSON.parse(await readFile(new URL("../evidence/approvals/qa-signoff.json", import.meta.url), "utf8"));

  assert.equal(packageJson.scripts["qa:m4:release-readiness"], "node scripts/qa/release-readiness.mjs");
  assert.equal(result.ok, true);
  assert.equal(result.classification, "M4_RELEASE_READINESS_PACKAGE_READY_WITH_APPROVALS_PENDING");
  assert.equal(result.release_candidate_created, false);
  assert.equal(result.release_candidate_claimed, false);
  assert.equal(result.production_ready_claimed, false);
  assert.equal(result.qa_full_claimed, false);
  assert.equal(result.contains_live_hexdns_evidence, false);
  assert.equal(result.contains_human_qa_signoff, false);
  assert.equal(result.contains_human_uat_signoff, false);
  assert.equal(release.status, "NOT_RELEASE_CANDIDATE");
  assert.equal(release.release_candidate_created, false);
  assert.equal(performance.status, "PENDING_RELEASE_CANDIDATE_RUN");
  assert.equal(performance.product_sre_approved, false);
  assert.equal(qaSignoff.status, "PENDING_HUMAN_APPROVAL");
  assert.equal(qaSignoff.qa_full_claimed, false);
});

test("M4 release readiness rejects populated pending approval fields", () => {
  assert.match(scriptText, /approval_decision must remain pending/);
  assert.match(scriptText, /approver identity must remain pending/);
  assert.match(scriptText, /approval dates must remain pending/);
  assert.match(scriptText, /signature_or_approval_reference must remain pending/);
  assert.match(scriptText, /hasUsablePendingText/);
  assert.match(scriptText, /HEXSHIELD_M4_RELEASE_READINESS_APPROVAL_PATHS/);
  assert.match(scriptText, /approvalFilesFromEnv/);
});

test("M4 release readiness rejects unexpected approved details in pending artifacts", async () => {
  const fixture = await createApprovalFixture();
  const edited = {
    ...fixture.securitySignoff,
    approval_decision: "APPROVED",
    approver_name: "security-reviewer",
    approval_date: "2026-08-01T00:00:00Z",
    expiry_or_review_date: "2099-08-01T00:00:00Z",
    signature_or_approval_reference: "SECURITY-APPROVAL-REF",
  };
  try {
    await writeFile(fixture.securitySignoffPath, `${JSON.stringify(edited, null, 2)}\n`);

    await assert.rejects(
      execFileAsync("npm", ["run", "qa:m4:release-readiness"], {
        cwd: repoRoot,
        env: {
          ...process.env,
          HEXSHIELD_M4_RELEASE_READINESS_APPROVAL_PATHS: fixture.approvalPaths.join(","),
        },
        maxBuffer: 10 * 1024 * 1024,
      }),
      (error) => {
        assert.equal(error.code, 1);
        const body = JSON.parse(error.stdout.slice(error.stdout.indexOf("{")));
        const security = body.approval_results.find((item) =>
          item.path.endsWith("security-signoff.json"));

        assert.equal(body.ok, false);
        assert.ok(security.issues.some((issue) => /approval_decision/.test(issue)));
        assert.ok(security.issues.some((issue) => /approver identity/.test(issue)));
        assert.ok(security.issues.some((issue) => /approval dates/.test(issue)));
        assert.ok(security.issues.some((issue) => /signature_or_approval_reference/.test(issue)));
        assert.doesNotMatch(error.stdout, /SECURITY-APPROVAL-REF/);
        return true;
      },
    );
  } finally {
    await rm(fixture.dir, { force: true, recursive: true });
  }
});

async function createApprovalFixture() {
  const dir = await mkdtemp(join(repoRoot, ".tmp-hexshield-release-readiness-"));
  const approvalNames = [
    "performance-target-approval.json",
    "security-signoff.json",
    "qa-signoff.json",
    "uat-signoff.json",
    "operations-signoff.json",
    "custody-signoff.json",
    "release-signoff.json",
  ];
  await mkdir(dir, { recursive: true });
  const approvalPaths = [];
  let securitySignoff = null;
  let securitySignoffPath = null;
  for (const name of approvalNames) {
    const sourcePath = new URL(`../evidence/approvals/${name}`, import.meta.url);
    const destinationPath = join(dir, name);
    const value = JSON.parse(await readFile(sourcePath, "utf8"));
    await writeFile(destinationPath, `${JSON.stringify(value, null, 2)}\n`);
    approvalPaths.push(destinationPath);
    if (name === "security-signoff.json") {
      securitySignoff = value;
      securitySignoffPath = destinationPath;
    }
  }
  return {
    dir,
    approvalPaths,
    securitySignoff,
    securitySignoffPath,
  };
}
