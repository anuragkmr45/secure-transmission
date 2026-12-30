import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const scriptText = await readFile(new URL("../scripts/qa/human-qa-readiness.mjs", import.meta.url), "utf8");

test("human QA readiness passes while QA_FULL and human signoff remain pending", async () => {
  const { stdout } = await execFileAsync("npm", ["run", "qa:human:readiness"], {
    cwd: repoRoot,
    maxBuffer: 10 * 1024 * 1024,
  });
  const result = JSON.parse(stdout.slice(stdout.indexOf("{")));
  const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));

  assert.equal(packageJson.scripts["qa:human:readiness"], "node scripts/qa/human-qa-readiness.mjs");
  assert.equal(result.ok, true);
  assert.equal(result.qa_full_claimed, false);
  assert.equal(result.live_hexdns_claimed, false);
  assert.equal(result.production_ready_claimed, false);
  assert.equal(result.human_qa_signoff_claimed, false);
  assert.equal(result.signoff.status, "PENDING_HUMAN_APPROVAL");
  assert.equal(result.signoff.approved, false);
  assert.equal(result.signoff.qa_full_claimed, false);
  assert.equal(result.signoff.contains_human_qa_signoff, false);
});

test("human QA readiness includes fail-closed pending signoff checks", () => {
  assert.match(scriptText, /approval_decision must remain pending/);
  assert.match(scriptText, /QA_FULL must not be claimed/);
  assert.match(scriptText, /release and evidence binding must remain pending/);
  assert.match(scriptText, /image_digests must remain empty/);
  assert.match(scriptText, /approver_name must remain pending/);
  assert.match(scriptText, /signature_or_approval_reference must remain pending/);
  assert.match(scriptText, /HEXSHIELD_HUMAN_QA_SIGNOFF_PATH/);
});

test("human QA readiness rejects invented approval details in pending signoff", async () => {
  const fixtureDir = await mkdtemp(join(repoRoot, ".tmp-hexshield-human-qa-signoff-"));
  const signoffPath = join(fixtureDir, "qa-signoff.json");
  const original = JSON.parse(await readFile(new URL("../evidence/approvals/qa-signoff.json", import.meta.url), "utf8"));
  const edited = {
    ...original,
    approval_decision: "APPROVED",
    approved: true,
    qa_full_claimed: true,
    production_ready_claimed: true,
    release_commit: "0123456789abcdef0123456789abcdef01234567",
    image_digests: ["hexshield-api@sha256:0123456789abcdef"],
    evidence_bundle_hash: "sha256:0123456789abcdef",
    approver_name: "qa-reviewer",
    approval_date: "2026-08-01T00:00:00Z",
    expiry_or_review_date: "2099-08-01T00:00:00Z",
    signature_or_approval_reference: "QA-APPROVAL-REF",
    contains_human_qa_signoff: true,
  };

  try {
    await writeFile(signoffPath, `${JSON.stringify(edited, null, 2)}\n`);

    await assert.rejects(
      execFileAsync("npm", ["run", "qa:human:readiness"], {
        cwd: repoRoot,
        env: {
          ...process.env,
          HEXSHIELD_HUMAN_QA_SIGNOFF_PATH: signoffPath,
        },
        maxBuffer: 10 * 1024 * 1024,
      }),
      (error) => {
        assert.equal(error.code, 1);
        const result = JSON.parse(error.stdout.slice(error.stdout.indexOf("{")));

        assert.equal(result.ok, false);
        assert.ok(result.signoff.issues.some((issue) => /approved/.test(issue)));
        assert.ok(result.signoff.issues.some((issue) => /approval_decision/.test(issue)));
        assert.ok(result.signoff.issues.some((issue) => /QA_FULL/.test(issue)));
        assert.ok(result.signoff.issues.some((issue) => /production readiness/.test(issue)));
        assert.ok(result.signoff.issues.some((issue) => /release and evidence/.test(issue)));
        assert.ok(result.signoff.issues.some((issue) => /image_digests/.test(issue)));
        assert.ok(result.signoff.issues.some((issue) => /approver_name/.test(issue)));
        assert.ok(result.signoff.issues.some((issue) => /approval dates/.test(issue)));
        assert.ok(result.signoff.issues.some((issue) => /signature_or_approval_reference/.test(issue)));
        assert.doesNotMatch(error.stdout, /QA-APPROVAL-REF/);
        assert.doesNotMatch(error.stdout, /qa-reviewer/);
        return true;
      },
    );
  } finally {
    await rm(fixtureDir, { force: true, recursive: true });
  }
});
