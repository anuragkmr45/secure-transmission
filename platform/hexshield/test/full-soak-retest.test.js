import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const scriptPath = new URL("../scripts/qa/full-soak-retest.mjs", import.meta.url);
const scriptText = await readFile(new URL("../scripts/qa/full-soak-retest.mjs", import.meta.url), "utf8");

test("M4 full soak retest is wired as a public command", async () => {
  const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));

  assert.equal(packageJson.scripts["qa:m4:soak-retest"], "node scripts/qa/full-soak-retest.mjs");
});

test("M4 full soak retest defaults to full duration and preserves release boundaries", () => {
  assert.match(scriptText, /1800/);
  assert.match(scriptText, /HEXSHIELD_M4_SOAK_ALLOW_SHORT/);
  assert.match(scriptText, /release_candidate_creation_allowed:\s*false/);
  assert.match(scriptText, /release_candidate_created:\s*false/);
  assert.match(scriptText, /production_approved:\s*false/);
  assert.match(scriptText, /production_ready_claimed:\s*false/);
  assert.match(scriptText, /qa_full_claimed:\s*false/);
  assert.match(scriptText, /contains_production_topology_evidence:\s*false/);
  assert.match(scriptText, /contains_live_hexdns_evidence:\s*false/);
  assert.match(scriptText, /production_gate_eligible:\s*false/);
  assert.match(scriptText, /performance_target_approval: performanceApprovalResult/);
  assert.match(scriptText, /performance target approval artifact must remain pending/);
  assert.match(scriptText, /approval_decision must remain pending/);
  assert.match(scriptText, /signature_or_approval_reference must remain pending/);
  assert.ok(scriptText.includes("evidence/execution/"));
});

test("M4 full soak retest rejects invented Product SRE approval before benchmark starts", async () => {
  const fixtureDir = await mkdtemp(join(repoRoot, ".tmp-hexshield-performance-approval-"));
  const approvalPath = join(fixtureDir, "performance-target-approval.json");
  const original = JSON.parse(
    await readFile(new URL("../evidence/approvals/performance-target-approval.json", import.meta.url), "utf8"),
  );
  const edited = {
    ...original,
    approval_decision: "APPROVED",
    approved: true,
    production_ready_claimed: true,
    release_commit: "0123456789abcdef0123456789abcdef01234567",
    image_digests: ["sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
    evidence_bundle_hash: "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
    approver_name: "product-sre-reviewer",
    approval_date: "2026-08-01T00:00:00Z",
    expiry_or_review_date: "2099-08-01T00:00:00Z",
    signature_or_approval_reference: "PERFORMANCE-APPROVAL-REF",
  };

  try {
    await writeFile(approvalPath, `${JSON.stringify(edited, null, 2)}\n`);

    await assert.rejects(
      execFileAsync(process.execPath, [scriptPath.pathname], {
        cwd: repoRoot,
        env: {
          ...process.env,
          HEXSHIELD_M4_PERFORMANCE_APPROVAL_PATH: approvalPath,
        },
        maxBuffer: 10 * 1024 * 1024,
      }),
      (error) => {
        assert.equal(error.code, 1);
        const result = JSON.parse(error.stdout.slice(error.stdout.indexOf("{")));

        assert.equal(result.ok, false);
        assert.equal(result.gate.status, "FAILED");
        assert.match(result.gate.error, /performance target approval artifact/);
        assert.equal(result.performance_target_approval.ok, false);
        assert.ok(result.performance_target_approval.issues.some((issue) => /approved/.test(issue)));
        assert.ok(result.performance_target_approval.issues.some((issue) => /approval_decision/.test(issue)));
        assert.ok(result.performance_target_approval.issues.some((issue) => /production readiness/.test(issue)));
        assert.ok(result.performance_target_approval.issues.some((issue) => /release and evidence/.test(issue)));
        assert.ok(result.performance_target_approval.issues.some((issue) => /image_digests/.test(issue)));
        assert.ok(result.performance_target_approval.issues.some((issue) => /approver_name/.test(issue)));
        assert.ok(result.performance_target_approval.issues.some((issue) => /approval dates/.test(issue)));
        assert.ok(result.performance_target_approval.issues.some((issue) => /signature_or_approval_reference/.test(issue)));
        assert.doesNotMatch(error.stdout, /PERFORMANCE-APPROVAL-REF/);
        assert.doesNotMatch(error.stdout, /product-sre-reviewer/);
        return true;
      },
    );
  } finally {
    await rm(fixtureDir, { force: true, recursive: true });
  }
});
