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
  new URL("../scripts/qa/release-supply-chain.mjs", import.meta.url),
  "utf8",
);

test("M4 release supply-chain gate is wired as a public command", async () => {
  const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));

  assert.equal(
    packageJson.scripts["qa:m4:release-supply-chain"],
    "node scripts/qa/release-supply-chain.mjs",
  );
});

test("M4 release supply-chain gate preserves release and approval boundaries", () => {
  assert.match(scriptText, /release_candidate_created:\s*false/);
  assert.match(scriptText, /release_candidate_claimed:\s*false/);
  assert.match(scriptText, /production_approved:\s*false/);
  assert.match(scriptText, /production_ready_claimed:\s*false/);
  assert.match(scriptText, /qa_full_claimed:\s*false/);
  assert.match(scriptText, /contains_production_release_signing_evidence:\s*false/);
  assert.match(scriptText, /contains_live_hexdns_evidence:\s*false/);
  assert.match(scriptText, /contains_human_qa_signoff:\s*false/);
  assert.match(scriptText, /contains_production_hardware_custody_evidence:\s*false/);
  assert.match(scriptText, /production_gate_eligible:\s*false/);
  assert.match(scriptText, /LOCAL_LAB_SIGNATURE_ONLY/);
  assert.match(scriptText, /production_release_signing:\s*false/);
  assert.match(scriptText, /private_key_exported:\s*false/);
  assert.match(scriptText, /clean_required_for_release_evidence:\s*true/);
  assert.match(scriptText, /source_digest_bound_to_commit/);
  assert.match(scriptText, /M4_LOCAL_RELEASE_SUPPLY_CHAIN_EVIDENCE_FAILED_DIRTY_WORKTREE/);
  assert.match(scriptText, /provenance\.working_tree_clean === true/);
  assert.match(scriptText, /deploy\/helm\/hexshield\/values\.yaml/);
  assert.match(scriptText, /all_helm_images_digest_pinned/);
  assert.match(scriptText, /release_signoff: releaseSignoffResult/);
  assert.match(scriptText, /production_release_signing_approved must remain false/);
  assert.match(scriptText, /release and evidence binding must remain pending/);
  assert.match(scriptText, /signature_or_approval_reference must remain pending/);
  assert.ok(scriptText.includes("evidence/execution/"));
});

test("M4 release supply-chain rejects invented release approval details", async () => {
  const fixtureDir = await mkdtemp(join(repoRoot, ".tmp-hexshield-release-signoff-"));
  const signoffPath = join(fixtureDir, "release-signoff.json");
  const original = await readFile(new URL("../evidence/approvals/release-signoff.json", import.meta.url), "utf8");
  const edited = {
    ...JSON.parse(original),
    approval_decision: "APPROVED",
    approved: true,
    production_release_signing_approved: true,
    production_ready_claimed: true,
    release_commit: "0123456789abcdef0123456789abcdef01234567",
    image_digests: ["sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
    evidence_bundle_hash: "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
    approver_name: "release-reviewer",
    approval_date: "2026-08-01T00:00:00Z",
    expiry_or_review_date: "2099-08-01T00:00:00Z",
    signature_or_approval_reference: "RELEASE-APPROVAL-REF",
  };

  try {
    await writeFile(signoffPath, `${JSON.stringify(edited, null, 2)}\n`);

    await assert.rejects(
      execFileAsync("npm", ["run", "qa:m4:release-supply-chain"], {
        cwd: repoRoot,
        env: {
          ...process.env,
          HEXSHIELD_M4_RELEASE_SIGNOFF_PATH: signoffPath,
        },
        maxBuffer: 30 * 1024 * 1024,
      }),
      (error) => {
        assert.equal(error.code, 1);
        const result = JSON.parse(error.stdout.slice(error.stdout.indexOf("{")));

        assert.equal(result.ok, false);
        assert.equal(result.release_signoff.ok, false);
        assert.ok(result.release_signoff.issues.some((issue) => /approved/.test(issue)));
        assert.ok(result.release_signoff.issues.some((issue) => /approval_decision/.test(issue)));
        assert.ok(result.release_signoff.issues.some((issue) => /production_release_signing_approved/.test(issue)));
        assert.ok(result.release_signoff.issues.some((issue) => /production readiness/.test(issue)));
        assert.ok(result.release_signoff.issues.some((issue) => /release and evidence/.test(issue)));
        assert.ok(result.release_signoff.issues.some((issue) => /image_digests/.test(issue)));
        assert.ok(result.release_signoff.issues.some((issue) => /approver_name/.test(issue)));
        assert.ok(result.release_signoff.issues.some((issue) => /approval dates/.test(issue)));
        assert.ok(result.release_signoff.issues.some((issue) => /signature_or_approval_reference/.test(issue)));
        assert.doesNotMatch(error.stdout, /RELEASE-APPROVAL-REF/);
        assert.doesNotMatch(error.stdout, /release-reviewer/);
        return true;
      },
    );
  } finally {
    await rm(fixtureDir, { force: true, recursive: true });
  }
});
