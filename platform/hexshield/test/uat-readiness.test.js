import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const scriptText = await readFile(new URL("../scripts/qa/uat-readiness.mjs", import.meta.url), "utf8");

test("UAT readiness package exposes required plan script matrix and pending signoff", async () => {
  const { stdout } = await execFileAsync("npm", ["run", "qa:uat:readiness"], {
    cwd: repoRoot,
    maxBuffer: 10 * 1024 * 1024,
  });
  const result = JSON.parse(stdout.slice(stdout.indexOf("{")));
  const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  const signoff = JSON.parse(await readFile(new URL("../evidence/approvals/uat-signoff.json", import.meta.url), "utf8"));

  assert.equal(packageJson.scripts["qa:uat:readiness"], "node scripts/qa/uat-readiness.mjs");
  assert.equal(result.ok, true);
  assert.equal(result.qa_full_claimed, false);
  assert.equal(result.human_uat_signoff_claimed, false);
  assert.equal(result.production_ready_claimed, false);
  assert.equal(result.live_hexdns_claimed, false);
  assert.equal(result.signoff.status, "PENDING_HUMAN_APPROVAL");
  assert.equal(signoff.uat_approved, false);
  assert.equal(signoff.contains_human_uat_signoff, false);
});

test("UAT readiness rejects populated fields in a pending signoff placeholder", () => {
  assert.match(scriptText, /reviewer identity must remain pending/);
  assert.match(scriptText, /reviewer decisions must remain pending/);
  assert.match(scriptText, /approval dates must remain pending/);
  assert.match(scriptText, /signature_or_approval_reference must remain pending/);
  assert.match(scriptText, /tested_image_digests must remain empty/);
  assert.match(scriptText, /HEXSHIELD_UAT_SIGNOFF_PATH/);
});

test("UAT readiness fails closed when pending signoff contains approval details", async () => {
  const fixtureDir = await mkdtemp(join(repoRoot, ".tmp-hexshield-uat-signoff-"));
  const signoffPath = join(fixtureDir, "uat-signoff.json");
  const original = JSON.parse(await readFile(new URL("../evidence/approvals/uat-signoff.json", import.meta.url), "utf8"));
  const edited = {
    ...original,
    release_commit: "0123456789abcdef0123456789abcdef01234567",
    tested_environment: "production-like-uat",
    tested_image_digests: ["hexshield-api@sha256:0123456789abcdef"],
    evidence_bundle_reference: "UAT-EVIDENCE-BUNDLE-REF",
    reviewers: {
      product_owner: "product-reviewer",
      operations_owner: "PENDING_HUMAN_APPROVAL",
      security_owner: "PENDING_HUMAN_APPROVAL",
      accessibility_reviewer: "PENDING_HUMAN_APPROVAL",
      release_owner: "PENDING_HUMAN_APPROVAL",
    },
    decisions: {
      product_owner: "APPROVED",
      operations_owner: "PENDING_HUMAN_APPROVAL",
      security_owner: "PENDING_HUMAN_APPROVAL",
      accessibility_reviewer: "PENDING_HUMAN_APPROVAL",
      release_owner: "PENDING_HUMAN_APPROVAL",
    },
    approval_date: "2026-08-01T00:00:00Z",
    expiry_or_review_date: "2099-08-01T00:00:00Z",
    signature_or_approval_reference: "UAT-APPROVAL-REF",
  };

  try {
    await writeFile(signoffPath, `${JSON.stringify(edited, null, 2)}\n`);

    await assert.rejects(
      execFileAsync("npm", ["run", "qa:uat:readiness"], {
        cwd: repoRoot,
        env: {
          ...process.env,
          HEXSHIELD_UAT_SIGNOFF_PATH: signoffPath,
        },
        maxBuffer: 10 * 1024 * 1024,
      }),
      (error) => {
        assert.equal(error.code, 1);
        const result = JSON.parse(error.stdout.slice(error.stdout.indexOf("{")));

        assert.equal(result.ok, false);
        assert.ok(result.signoff.issues.some((issue) => /release, environment, and evidence/.test(issue)));
        assert.ok(result.signoff.issues.some((issue) => /tested_image_digests/.test(issue)));
        assert.ok(result.signoff.issues.some((issue) => /reviewer identity/.test(issue)));
        assert.ok(result.signoff.issues.some((issue) => /reviewer decisions/.test(issue)));
        assert.ok(result.signoff.issues.some((issue) => /approval dates/.test(issue)));
        assert.ok(result.signoff.issues.some((issue) => /signature_or_approval_reference/.test(issue)));
        assert.doesNotMatch(error.stdout, /UAT-APPROVAL-REF/);
        assert.doesNotMatch(error.stdout, /product-reviewer/);
        return true;
      },
    );
  } finally {
    await rm(fixtureDir, { force: true, recursive: true });
  }
});
