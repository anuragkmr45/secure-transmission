import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import test from "node:test";

const execFileAsync = promisify(execFile);
const scriptPath = new URL("../scripts/qa/production-topology-qualification.mjs", import.meta.url);
const scriptText = await readFile(scriptPath, "utf8");
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const releaseCommit = "b4b8f21fff7185977208b583903dbbd17d987767";
const releaseImageDigests = [
  "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
];
const evidenceBundleHash = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

test("M4 production topology qualification gate is wired as a public command", async () => {
  const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));

  assert.equal(
    packageJson.scripts["qa:m4:production-topology"],
    "node scripts/qa/production-topology-qualification.mjs",
  );
});

test("M4 production topology qualification preserves release and approval boundaries", () => {
  assert.match(scriptText, /release_candidate_created:\s*false/);
  assert.match(scriptText, /release_candidate_claimed:\s*false/);
  assert.match(scriptText, /release_candidate_creation_allowed:\s*false/);
  assert.match(scriptText, /production_approved:\s*false/);
  assert.match(scriptText, /production_ready_claimed:\s*false/);
  assert.match(scriptText, /qa_full_claimed:\s*false/);
  assert.match(scriptText, /contains_external_scanner_reports:\s*false/);
  assert.match(scriptText, /contains_live_hexdns_evidence:\s*false/);
  assert.match(scriptText, /contains_human_qa_signoff:\s*false/);
  assert.match(scriptText, /production_gate_eligible:\s*false/);
  assert.match(scriptText, /missing_topology_is_not_pass:\s*true/);
  assert.match(scriptText, /local_benchmark_is_not_production_topology:\s*true/);
  assert.match(scriptText, /product_sre_approval_is_not_invented:\s*true/);
  assert.match(scriptText, /signature_or_approval_reference/);
  assert.match(scriptText, /expiry_or_review_date/);
  assert.match(scriptText, /Product\/SRE approval release_candidate_commit must match/);
  assert.match(scriptText, /Product\/SRE approval release_candidate_image_digests must match/);
  assert.match(scriptText, /Product\/SRE approval evidence_bundle_hash must match/);
  assert.match(scriptText, /release_candidate_image_digests/);
  assert.match(scriptText, /evidence_bundle_hash must match/);
});

test("M4 production topology qualification fails closed when approved evidence is absent", async () => {
  try {
    await execFileAsync(process.execPath, [scriptPath.pathname], {
      env: {
        PATH: "/usr/bin:/bin",
        HOME: process.env.HOME,
        TMPDIR: process.env.TMPDIR,
      },
      maxBuffer: 1024 * 1024,
    });
    assert.fail("production topology qualification should fail closed");
  } catch (error) {
    assert.equal(error.code, 3);
    const body = JSON.parse(error.stdout);
    assert.equal(body.ok, false);
    assert.equal(body.status, "BLOCKED_EXTERNAL");
    assert.equal(body.blocked_not_passed, true);
    assert.equal(body.classification, "M4_PRODUCTION_TOPOLOGY_QUALIFICATION_BLOCKED_INPUT_MISSING");
    assert.equal(body.contains_production_topology_evidence, false);
    assert.equal(body.contains_database_pool_saturation_evidence, false);
    assert.equal(body.product_sre_approved, false);
    assert.ok(body.required_external_inputs.includes("approved production-like topology descriptor"));
  }
});

test("M4 production topology qualification accepts complete fresh Product/SRE approval evidence", async () => {
  const fixture = await createProductionTopologyFixture();
  try {
    const { stdout } = await runProductionTopologyFixture(fixture);
    const body = JSON.parse(stdout);

    assert.equal(body.ok, true);
    assert.equal(body.classification, "M4_PRODUCTION_TOPOLOGY_QUALIFICATION_PASSED");
    assert.equal(body.status, "IMPLEMENTED_AND_RUNTIME_VERIFIED");
    assert.equal(body.product_sre_approved, true);
    assert.equal(body.contains_production_topology_evidence, true);
    assert.equal(body.contains_database_pool_saturation_evidence, true);
    assert.equal(body.production_ready_claimed, false);
    assert.equal(body.qa_full_claimed, false);
    assert.equal(body.input_artifact.accepted, true);
    assert.doesNotMatch(stdout, /PROD-SRE-APPROVAL-REF/);
  } finally {
    await rm(fixture.dir, { force: true, recursive: true });
  }
});

test("M4 production topology qualification rejects malformed release candidate metadata", async () => {
  const fixture = await createProductionTopologyFixture();
  try {
    await writeJson(fixture.releasePath, {
      status: "RELEASE_CANDIDATE",
      release_candidate_created: true,
      release_commit: "1234",
      image_digests: ["not-a-sha256-digest"],
      evidence_bundle_hash: "PENDING_RELEASE_CANDIDATE",
    });

    await assert.rejects(
      runProductionTopologyFixture(fixture),
      (error) => {
        assert.equal(error.code, 3);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.classification, "M4_PRODUCTION_TOPOLOGY_QUALIFICATION_BLOCKED_RELEASE_CANDIDATE_MISSING");
        assert.equal(body.status, "BLOCKED_EXTERNAL");
        assert.equal(body.contains_production_topology_evidence, false);
        assert.doesNotMatch(error.stdout, /not-a-sha256-digest/);
        assert.doesNotMatch(error.stdout, /PENDING_RELEASE_CANDIDATE/);
        return true;
      },
    );
  } finally {
    await rm(fixture.dir, { force: true, recursive: true });
  }
});

test("M4 production topology qualification requires evidence to bind release artifacts", async () => {
  const digestFixture = await createProductionTopologyFixture();
  try {
    await writeJson(digestFixture.inputPath, productionTopologyArtifact({
      release_candidate_image_digests: [
        "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
      ],
    }));

    await assert.rejects(
      runProductionTopologyFixture(digestFixture),
      (error) => {
        assert.equal(error.code, 1);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.classification, "M4_PRODUCTION_TOPOLOGY_QUALIFICATION_FAILED_INVALID_EVIDENCE");
        assert.equal(body.status, "FAILED");
        assert.ok(body.validation_issues.some((issue) => /release_candidate_image_digests/.test(issue)));
        assert.doesNotMatch(error.stdout, /ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff/);
        return true;
      },
    );
  } finally {
    await rm(digestFixture.dir, { force: true, recursive: true });
  }

  const bundleFixture = await createProductionTopologyFixture();
  try {
    await writeJson(bundleFixture.inputPath, productionTopologyArtifact({
      evidence_bundle_hash: "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    }));

    await assert.rejects(
      runProductionTopologyFixture(bundleFixture),
      (error) => {
        assert.equal(error.code, 1);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.classification, "M4_PRODUCTION_TOPOLOGY_QUALIFICATION_FAILED_INVALID_EVIDENCE");
        assert.equal(body.status, "FAILED");
        assert.ok(body.validation_issues.some((issue) => /evidence_bundle_hash/.test(issue)));
        assert.doesNotMatch(error.stdout, /ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff/);
        return true;
      },
    );
  } finally {
    await rm(bundleFixture.dir, { force: true, recursive: true });
  }
});

test("M4 production topology qualification rejects expired Product/SRE approval evidence", async () => {
  const fixture = await createProductionTopologyFixture();
  try {
    await writeJson(fixture.inputPath, productionTopologyArtifact({
      approvals: productSreApproval({
        signature_or_approval_reference: "PROD-SRE-APPROVAL-REF",
        expiry_or_review_date: "2026-08-02T00:00:00Z",
      }),
    }));

    await assert.rejects(
      runProductionTopologyFixture(fixture),
      (error) => {
        assert.equal(error.code, 1);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.classification, "M4_PRODUCTION_TOPOLOGY_QUALIFICATION_FAILED_INVALID_EVIDENCE");
        assert.equal(body.status, "FAILED");
        assert.ok(body.validation_issues.some((issue) => /expired/.test(issue)));
        assert.doesNotMatch(error.stdout, /PROD-SRE-APPROVAL-REF/);
        return true;
      },
    );
  } finally {
    await rm(fixture.dir, { force: true, recursive: true });
  }
});

test("M4 production topology qualification rejects placeholder Product/SRE approval references", async () => {
  const fixture = await createProductionTopologyFixture();
  try {
    await writeJson(fixture.inputPath, productionTopologyArtifact({
      approvals: productSreApproval({
        signature_or_approval_reference: "pending_human_approval",
      }),
    }));

    await assert.rejects(
      runProductionTopologyFixture(fixture),
      (error) => {
        assert.equal(error.code, 1);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.classification, "M4_PRODUCTION_TOPOLOGY_QUALIFICATION_FAILED_INVALID_EVIDENCE");
        assert.equal(body.status, "FAILED");
        assert.ok(body.validation_issues.some((issue) => /signature_or_approval_reference/.test(issue)));
        assert.doesNotMatch(error.stdout, /pending_human_approval/i);
        return true;
      },
    );
  } finally {
    await rm(fixture.dir, { force: true, recursive: true });
  }
});

test("M4 production topology qualification requires Product SRE approval to bind release artifacts", async () => {
  const commitFixture = await createProductionTopologyFixture();
  try {
    await writeJson(commitFixture.inputPath, productionTopologyArtifact({
      approvals: productSreApproval({
        release_candidate_commit: "ffffffffffffffffffffffffffffffffffffffff",
      }),
    }));

    await assert.rejects(
      runProductionTopologyFixture(commitFixture),
      (error) => {
        assert.equal(error.code, 1);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.classification, "M4_PRODUCTION_TOPOLOGY_QUALIFICATION_FAILED_INVALID_EVIDENCE");
        assert.ok(body.validation_issues.some((issue) => /Product\/SRE approval release_candidate_commit/.test(issue)));
        assert.doesNotMatch(error.stdout, /ffffffffffffffffffffffffffffffffffffffff/);
        return true;
      },
    );
  } finally {
    await rm(commitFixture.dir, { force: true, recursive: true });
  }

  const digestFixture = await createProductionTopologyFixture();
  try {
    await writeJson(digestFixture.inputPath, productionTopologyArtifact({
      approvals: productSreApproval({
        release_candidate_image_digests: [
          "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ],
      }),
    }));

    await assert.rejects(
      runProductionTopologyFixture(digestFixture),
      (error) => {
        assert.equal(error.code, 1);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.classification, "M4_PRODUCTION_TOPOLOGY_QUALIFICATION_FAILED_INVALID_EVIDENCE");
        assert.ok(body.validation_issues.some((issue) => /Product\/SRE approval release_candidate_image_digests/.test(issue)));
        assert.doesNotMatch(error.stdout, /ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff/);
        return true;
      },
    );
  } finally {
    await rm(digestFixture.dir, { force: true, recursive: true });
  }

  const bundleFixture = await createProductionTopologyFixture();
  try {
    await writeJson(bundleFixture.inputPath, productionTopologyArtifact({
      approvals: productSreApproval({
        evidence_bundle_hash: "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
      }),
    }));

    await assert.rejects(
      runProductionTopologyFixture(bundleFixture),
      (error) => {
        assert.equal(error.code, 1);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.classification, "M4_PRODUCTION_TOPOLOGY_QUALIFICATION_FAILED_INVALID_EVIDENCE");
        assert.ok(body.validation_issues.some((issue) => /Product\/SRE approval evidence_bundle_hash/.test(issue)));
        assert.doesNotMatch(error.stdout, /ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff/);
        return true;
      },
    );
  } finally {
    await rm(bundleFixture.dir, { force: true, recursive: true });
  }
});

test("M4 production topology qualification rejects external release evidence override", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hexshield-production-topology-external-"));
  const outsideReleasePath = join(dir, "release-candidate.json");
  try {
    await writeJson(outsideReleasePath, {});

    await assert.rejects(
      execFileAsync(process.execPath, [scriptPath.pathname], {
        env: {
          PATH: "/usr/bin:/bin",
          HOME: process.env.HOME,
          TMPDIR: process.env.TMPDIR,
          HEXSHIELD_M4_RELEASE_EVIDENCE_PATH: outsideReleasePath,
        },
        maxBuffer: 1024 * 1024,
      }),
      (error) => {
        assert.equal(error.code, 1);
        assert.match(error.stderr, /production-topology release input must stay inside repository/);
        assert.doesNotMatch(error.stderr, new RegExp(escapeRegExp(dir)));
        return true;
      },
    );
  } finally {
    await rm(dir, { force: true, recursive: true });
  }
});

async function createProductionTopologyFixture() {
  const dir = await mkdtemp(join(repoRoot, ".tmp-hexshield-production-topology-"));
  const releasePath = join(dir, "release-candidate.json");
  const inputPath = join(dir, "production-topology.json");

  await writeJson(releasePath, {
    status: "RELEASE_CANDIDATE",
    release_candidate_created: true,
    release_commit: releaseCommit,
    image_digests: releaseImageDigests,
    evidence_bundle_hash: evidenceBundleHash,
  });
  await writeJson(inputPath, productionTopologyArtifact());

  return { dir, releasePath, inputPath };
}

function runProductionTopologyFixture(fixture) {
  return execFileAsync(process.execPath, [scriptPath.pathname], {
    env: {
      PATH: "/usr/bin:/bin",
      HOME: process.env.HOME,
      TMPDIR: process.env.TMPDIR,
      HEXSHIELD_M4_RELEASE_EVIDENCE_PATH: fixture.releasePath,
      HEXSHIELD_M4_PRODUCTION_TOPOLOGY_INPUT: fixture.inputPath,
      HEXSHIELD_M4_PRODUCTION_TOPOLOGY_DECISION_NOW: "2026-08-06T00:00:00Z",
    },
    maxBuffer: 1024 * 1024,
  });
}

function productionTopologyArtifact(overrides = {}) {
  const base = {
    artifact_type: "hexshield_v1_production_topology_performance_evidence",
    release_candidate_commit: releaseCommit,
    release_candidate_image_digests: releaseImageDigests,
    topology: {
      profile: "production-like",
      approved: true,
    },
    load_shape: {
      approved: true,
      requests_per_second: 100,
    },
    database_pool: {
      max_connections: 50,
      waiting_count_p95: 0,
      saturation_percent_p95: 60,
    },
    measurements: Object.fromEntries(
      ["api", "dashboard", "worker", "xds_sds", "opa", "envoy", "certificate_lifecycle", "protected_path", "soak"]
        .map((id) => [id, { status: "PASSED", errors: 0, p95_ms: 50 }]),
    ),
    failure_cases: Object.fromEntries(
      ["api_restart", "worker_restart", "xds_outage", "sds_outage", "database_failover_or_restart", "backup_restore", "anti_replay", "forward_recovery"]
        .map((id) => [id, true]),
    ),
    approvals: productSreApproval(),
    contains_private_key: false,
    contains_token: false,
    contains_authorization_header: false,
    contains_session_cookie: false,
    contains_raw_dns01_value: false,
    contains_hsm_pin: false,
    evidence_bundle_hash: evidenceBundleHash,
  };
  return {
    ...base,
    ...overrides,
  };
}

function productSreApproval(overrides = {}) {
  return {
    product_sre_approved: true,
    approver: "product-sre-reviewer",
    approved_at: "2026-08-01T00:00:00Z",
    expiry_or_review_date: "2099-08-01T00:00:00Z",
    signature_or_approval_reference: "PROD-SRE-APPROVAL-REF",
    release_candidate_commit: releaseCommit,
    release_candidate_image_digests: releaseImageDigests,
    evidence_bundle_hash: evidenceBundleHash,
    ...overrides,
  };
}

async function writeJson(path, value) {
  await writeFile(path, `${JSON.stringify(value, null, 2)}\n`);
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
