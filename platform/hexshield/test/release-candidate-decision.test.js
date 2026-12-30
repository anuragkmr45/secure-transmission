import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import test from "node:test";

const execFileAsync = promisify(execFile);
const scriptPath = new URL("../scripts/qa/release-candidate-decision.mjs", import.meta.url);
const scriptText = await readFile(scriptPath, "utf8");
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const releaseCommit = "5eda8b8fe8b38ff20f5d5c0171b8bd07c1c4ca30";
const releaseImageDigests = [
  "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
];
const evidenceBundleHash = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

test("M4 release candidate decision gate is wired as a public command", async () => {
  const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));

  assert.equal(
    packageJson.scripts["qa:m4:release-decision"],
    "node scripts/qa/release-candidate-decision.mjs",
  );
});

test("M4 release candidate decision preserves release and approval boundaries", () => {
  assert.match(scriptText, /release_candidate_created:\s*false/);
  assert.match(scriptText, /release_candidate_claimed:\s*false/);
  assert.match(scriptText, /production_approved:\s*false/);
  assert.match(scriptText, /production_ready_claimed:\s*false/);
  assert.match(scriptText, /qa_full_claimed:\s*false/);
  assert.match(scriptText, /production_gate_eligible:\s*false/);
  assert.match(scriptText, /release_candidate_is_not_created_by_this_gate:\s*true/);
  assert.match(scriptText, /pending_approval_is_not_approval:\s*true/);
  assert.match(scriptText, /local_signature_is_not_production_signing:\s*true/);
  assert.match(scriptText, /signature_or_approval_reference/);
  assert.match(scriptText, /expiry_or_review_date/);
  assert.match(scriptText, /release_commit does not match/);
  assert.match(scriptText, /image_digests do not match/);
  assert.match(scriptText, /evidence_bundle_hash/);
});

test("M4 release candidate decision fails closed while mandatory gates remain open", async () => {
  try {
    await execFileAsync(process.execPath, [scriptPath.pathname], {
      env: {
        PATH: "/usr/bin:/bin",
        HOME: process.env.HOME,
        TMPDIR: process.env.TMPDIR,
      },
      maxBuffer: 1024 * 1024,
    });
    assert.fail("release candidate decision should fail closed");
  } catch (error) {
    assert.equal(error.code, 3);
    const body = JSON.parse(error.stdout);
    assert.equal(body.ok, false);
    assert.equal(body.status, "BLOCKED_EXTERNAL_OR_HUMAN");
    assert.equal(body.blocked_not_passed, true);
    assert.equal(body.release_candidate_created, false);
    assert.equal(body.release_candidate_creation_allowed, false);
    assert.equal(body.production_ready_claimed, false);
    assert.equal(body.qa_full_claimed, false);
    assert.ok(body.blockers.some((blocker) => blocker.id === "external_scanners"));
    assert.ok(body.blockers.some((blocker) => blocker.id === "production_topology"));
    assert.ok(body.blockers.some((blocker) => blocker.id === "qa_signoff"));
    assert.ok(body.blockers.some((blocker) => blocker.id === "release_artifacts"));
    assert.ok(body.approval_results.every((item) => item.image_digests_match === false));
  }
});

test("M4 release candidate decision allows creation only with fresh approval artifacts", async () => {
  const fixture = await createReleaseDecisionFixture();
  try {
    const { stdout } = await runReleaseDecisionFixture(fixture);
    const body = JSON.parse(stdout);

    assert.equal(body.ok, true);
    assert.equal(body.status, "RELEASE_CANDIDATE_READY");
    assert.equal(body.release_candidate_created, false);
    assert.equal(body.release_candidate_creation_allowed, true);
    assert.equal(body.production_approved, false);
    assert.equal(body.production_ready_claimed, false);
    assert.equal(body.qa_full_claimed, false);
    assert.equal(body.blockers.length, 0);
    assert.ok(body.approval_results.every((item) => item.approval_date_valid === true));
    assert.ok(body.approval_results.every((item) => item.expiry_or_review_date_valid === true));
    assert.ok(body.approval_results.every((item) => item.approval_reference_present === true));
    assert.ok(body.approval_results.every((item) => item.approver_identity_present === true));
    assert.ok(body.approval_results.every((item) => item.approval_decision_present === true));
    assert.ok(body.approval_results.every((item) => item.release_commit_matches === true));
    assert.ok(body.approval_results.every((item) => item.image_digests_match === true));
    assert.ok(body.approval_results.every((item) => item.evidence_bundle_hash_present === true));
    assert.ok(body.approval_results.every((item) => item.evidence_bundle_hash_matches === true));
    assert.ok(body.approval_results.every((item) => item.limitations_present === true));
  } finally {
    await rm(fixture.dir, { force: true, recursive: true });
  }
});

test("M4 release candidate decision rejects malformed release artifact metadata", async () => {
  const fixture = await createReleaseDecisionFixture();
  try {
    const release = await readJson(fixture.releasePath);
    await writeJson(fixture.releasePath, {
      ...release,
      release_commit: "1234",
      image_digests: ["not-a-sha256-digest"],
      evidence_bundle_hash: "PENDING_RELEASE_CANDIDATE",
    });

    await assert.rejects(
      runReleaseDecisionFixture(fixture),
      (error) => {
        assert.equal(error.code, 3);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.release_candidate_creation_allowed, false);
        assert.ok(body.blockers.some((blocker) => blocker.id === "release_artifacts"));
        assert.ok(body.blockers.some((blocker) => /commit, image digest set, and evidence bundle hash/.test(blocker.reason)));
        assert.doesNotMatch(error.stdout, /not-a-sha256-digest/);
        assert.doesNotMatch(error.stdout, /PENDING_RELEASE_CANDIDATE/);
        return true;
      },
    );
  } finally {
    await rm(fixture.dir, { force: true, recursive: true });
  }
});

test("M4 release candidate decision requires approvals to bind exact release artifacts", async () => {
  const commitFixture = await createReleaseDecisionFixture();
  try {
    await writeJson(commitFixture.approvalPaths[1], approvalArtifact({
      signature_or_approval_reference: "APPROVAL-REF-SECURITY",
      release_commit: "0000000000000000000000000000000000000000",
    }));

    await assert.rejects(
      runReleaseDecisionFixture(commitFixture),
      (error) => {
        assert.equal(error.code, 3);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.release_candidate_creation_allowed, false);
        assert.ok(body.blockers.some((blocker) => blocker.id === "security_signoff"));
        assert.ok(body.blockers.some((blocker) => /release_commit/.test(blocker.reason)));
        assert.doesNotMatch(error.stdout, /APPROVAL-REF-SECURITY/);
        assert.doesNotMatch(error.stdout, /0000000000000000000000000000000000000000/);
        return true;
      },
    );
  } finally {
    await rm(commitFixture.dir, { force: true, recursive: true });
  }

  const digestFixture = await createReleaseDecisionFixture();
  try {
    await writeJson(digestFixture.approvalPaths[1], approvalArtifact({
      signature_or_approval_reference: "APPROVAL-REF-SECURITY",
      image_digests: [
        "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
      ],
    }));

    await assert.rejects(
      runReleaseDecisionFixture(digestFixture),
      (error) => {
        assert.equal(error.code, 3);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.release_candidate_creation_allowed, false);
        assert.ok(body.blockers.some((blocker) => blocker.id === "security_signoff"));
        assert.ok(body.blockers.some((blocker) => /image_digests/.test(blocker.reason)));
        assert.doesNotMatch(error.stdout, /APPROVAL-REF-SECURITY/);
        assert.doesNotMatch(error.stdout, /ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff/);
        return true;
      },
    );
  } finally {
    await rm(digestFixture.dir, { force: true, recursive: true });
  }

  const evidenceFixture = await createReleaseDecisionFixture();
  try {
    await writeJson(evidenceFixture.approvalPaths[1], approvalArtifact({
      signature_or_approval_reference: "APPROVAL-REF-SECURITY",
      evidence_bundle_hash: "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    }));

    await assert.rejects(
      runReleaseDecisionFixture(evidenceFixture),
      (error) => {
        assert.equal(error.code, 3);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.release_candidate_creation_allowed, false);
        assert.ok(body.blockers.some((blocker) => blocker.id === "security_signoff"));
        assert.ok(body.blockers.some((blocker) => /evidence_bundle_hash/.test(blocker.reason)));
        assert.doesNotMatch(error.stdout, /APPROVAL-REF-SECURITY/);
        assert.doesNotMatch(error.stdout, /ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff/);
        return true;
      },
    );
  } finally {
    await rm(evidenceFixture.dir, { force: true, recursive: true });
  }
});

test("M4 release candidate decision rejects placeholder approver and decision fields", async () => {
  const fixture = await createReleaseDecisionFixture();
  try {
    await writeJson(fixture.approvalPaths[1], approvalArtifact({
      signature_or_approval_reference: "APPROVAL-REF-SECURITY",
      approver_name: "pending_human_approval",
    }));

    await assert.rejects(
      runReleaseDecisionFixture(fixture),
      (error) => {
        assert.equal(error.code, 3);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.release_candidate_creation_allowed, false);
        assert.ok(body.blockers.some((blocker) => blocker.id === "security_signoff"));
        assert.ok(body.blockers.some((blocker) => /approver_name or approver_role/.test(blocker.reason)));
        assert.doesNotMatch(error.stdout, /APPROVAL-REF-SECURITY/);
        assert.doesNotMatch(error.stdout, /pending_human_approval/i);
        return true;
      },
    );
  } finally {
    await rm(fixture.dir, { force: true, recursive: true });
  }
});

test("M4 release candidate decision rejects expired approval artifacts", async () => {
  const fixture = await createReleaseDecisionFixture();
  try {
    await writeJson(fixture.approvalPaths[1], approvalArtifact({
      signature_or_approval_reference: "APPROVAL-REF-SECURITY",
      expiry_or_review_date: "2026-08-02T00:00:00Z",
    }));

    await assert.rejects(
      runReleaseDecisionFixture(fixture),
      (error) => {
        assert.equal(error.code, 3);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.release_candidate_creation_allowed, false);
        assert.ok(body.blockers.some((blocker) => blocker.id === "security_signoff"));
        assert.ok(body.blockers.some((blocker) => /expired/.test(blocker.reason)));
        assert.doesNotMatch(error.stdout, /APPROVAL-REF-SECURITY/);
        return true;
      },
    );
  } finally {
    await rm(fixture.dir, { force: true, recursive: true });
  }
});

test("M4 release candidate decision rejects future and placeholder approval artifacts", async () => {
  const futureFixture = await createReleaseDecisionFixture();
  try {
    await writeJson(futureFixture.approvalPaths[1], approvalArtifact({
      signature_or_approval_reference: "APPROVAL-REF-SECURITY",
      approval_date: "2099-08-01T00:00:00Z",
      expiry_or_review_date: "2100-08-01T00:00:00Z",
    }));

    await assert.rejects(
      runReleaseDecisionFixture(futureFixture),
      (error) => {
        assert.equal(error.code, 3);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.release_candidate_creation_allowed, false);
        assert.ok(body.blockers.some((blocker) => blocker.id === "security_signoff"));
        assert.ok(body.blockers.some((blocker) => /future/.test(blocker.reason)));
        assert.doesNotMatch(error.stdout, /APPROVAL-REF-SECURITY/);
        return true;
      },
    );
  } finally {
    await rm(futureFixture.dir, { force: true, recursive: true });
  }

  const placeholderFixture = await createReleaseDecisionFixture();
  try {
    await writeJson(placeholderFixture.approvalPaths[1], approvalArtifact({
      signature_or_approval_reference: "pending_human_approval",
    }));

    await assert.rejects(
      runReleaseDecisionFixture(placeholderFixture),
      (error) => {
        assert.equal(error.code, 3);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.release_candidate_creation_allowed, false);
        assert.ok(body.blockers.some((blocker) => blocker.id === "security_signoff"));
        assert.ok(body.blockers.some((blocker) => /signature_or_approval_reference/.test(blocker.reason)));
        assert.doesNotMatch(error.stdout, /pending_human_approval/i);
        return true;
      },
    );
  } finally {
    await rm(placeholderFixture.dir, { force: true, recursive: true });
  }
});

test("M4 release candidate decision rejects external override input files", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hexshield-release-decision-external-"));
  const outsidePath = join(dir, "release-candidate.json");
  try {
    await writeJson(outsidePath, {});

    await assert.rejects(
      execFileAsync(process.execPath, [scriptPath.pathname], {
        env: {
          PATH: "/usr/bin:/bin",
          HOME: process.env.HOME,
          TMPDIR: process.env.TMPDIR,
          HEXSHIELD_M4_RELEASE_EVIDENCE_PATH: outsidePath,
        },
        maxBuffer: 1024 * 1024,
      }),
      (error) => {
        assert.equal(error.code, 1);
        assert.match(error.stderr, /Release decision input path must stay inside repository/);
        assert.doesNotMatch(error.stderr, new RegExp(escapeRegExp(dir)));
        return true;
      },
    );
  } finally {
    await rm(dir, { force: true, recursive: true });
  }
});

async function createReleaseDecisionFixture() {
  const dir = await mkdtemp(join(repoRoot, ".tmp-hexshield-release-decision-"));
  const releasePath = join(dir, "release-candidate.json");
  const performancePath = join(dir, "release-candidate-summary.json");
  const approvalNames = [
    "performance-target-approval.json",
    "security-signoff.json",
    "qa-signoff.json",
    "uat-signoff.json",
    "operations-signoff.json",
    "custody-signoff.json",
    "release-signoff.json",
  ];
  const approvalPaths = approvalNames.map((name) => join(dir, name));

  await writeJson(releasePath, {
    status: "NOT_RELEASE_CANDIDATE",
    release_candidate_created: false,
    full_duration_local_soak_retest: {
      status: "M4_FULL_DURATION_SOAK_PASSED",
    },
    local_release_supply_chain_evidence: {
      status: "M4_LOCAL_RELEASE_SUPPLY_CHAIN_EVIDENCE_PASSED_WITH_EXTERNAL_APPROVALS_PENDING",
      production_release_signing: true,
    },
    external_scanner_qualification: {
      contains_external_scanner_reports: true,
    },
    production_topology_qualification: {
      contains_production_topology_evidence: true,
      contains_database_pool_saturation_evidence: true,
      product_sre_approved: true,
    },
    contains_live_hexdns_evidence: true,
    contains_human_qa_signoff: true,
    contains_human_uat_signoff: true,
    contains_production_hardware_custody_evidence: true,
    release_commit: releaseCommit,
    image_digests: releaseImageDigests,
    evidence_bundle_hash: evidenceBundleHash,
    production_ready_claimed: false,
    qa_full_claimed: false,
  });
  await writeJson(performancePath, {
    product_sre_approved: true,
    production_ready_claimed: false,
  });
  await Promise.all(approvalPaths.map((approvalPath, index) => writeJson(approvalPath, approvalArtifact({
    signature_or_approval_reference: `APPROVAL-REF-${index}`,
  }))));

  return {
    dir,
    releasePath,
    performancePath,
    approvalPaths,
  };
}

function runReleaseDecisionFixture(fixture) {
  return execFileAsync(process.execPath, [scriptPath.pathname], {
    env: {
      PATH: "/usr/bin:/bin",
      HOME: process.env.HOME,
      TMPDIR: process.env.TMPDIR,
      HEXSHIELD_M4_RELEASE_EVIDENCE_PATH: fixture.releasePath,
      HEXSHIELD_M4_PERFORMANCE_EVIDENCE_PATH: fixture.performancePath,
      HEXSHIELD_M4_APPROVAL_PATHS: fixture.approvalPaths.join(","),
      HEXSHIELD_M4_RELEASE_DECISION_NOW: "2026-08-06T00:00:00Z",
    },
    maxBuffer: 1024 * 1024,
  });
}

function approvalArtifact(overrides = {}) {
  return {
    status: "APPROVED",
    approved: true,
    approval_decision: "APPROVED",
    approver_name: "release-reviewer",
    approver_role: "Release approver",
    release_commit: releaseCommit,
    image_digests: releaseImageDigests,
    evidence_bundle_hash: evidenceBundleHash,
    limitations: [],
    approval_date: "2026-08-01T00:00:00Z",
    expiry_or_review_date: "2099-08-01T00:00:00Z",
    production_ready_claimed: false,
    qa_full_claimed: false,
    contains_private_key: false,
    contains_hsm_pin: false,
    contains_token: false,
    contains_authorization_header: false,
    contains_session_cookie: false,
    contains_raw_dns01_value: false,
    ...overrides,
  };
}

async function writeJson(path, value) {
  await writeFile(path, `${JSON.stringify(value, null, 2)}\n`);
}

async function readJson(path) {
  return JSON.parse(await readFile(path, "utf8"));
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
