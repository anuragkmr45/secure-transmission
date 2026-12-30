import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import test from "node:test";

const execFileAsync = promisify(execFile);
const scriptPath = new URL("../scripts/qa/external-scanner-qualification.mjs", import.meta.url);
const scriptText = await readFile(scriptPath, "utf8");
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const releaseCommit = "b4b8f21fff7185977208b583903dbbd17d987767";
const releaseImageDigests = [
  "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
];
const evidenceBundleHash = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

test("M4 external scanner qualification gate is wired as a public command", async () => {
  const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));

  assert.equal(
    packageJson.scripts["qa:m4:external-scanners"],
    "node scripts/qa/external-scanner-qualification.mjs",
  );
});

test("M4 external scanner qualification preserves release and evidence boundaries", () => {
  assert.match(scriptText, /release_candidate_created:\s*false/);
  assert.match(scriptText, /release_candidate_claimed:\s*false/);
  assert.match(scriptText, /production_approved:\s*false/);
  assert.match(scriptText, /production_ready_claimed:\s*false/);
  assert.match(scriptText, /qa_full_claimed:\s*false/);
  assert.match(scriptText, /contains_external_scanner_reports:\s*false/);
  assert.match(scriptText, /contains_live_hexdns_evidence:\s*false/);
  assert.match(scriptText, /contains_human_qa_signoff:\s*false/);
  assert.match(scriptText, /production_gate_eligible:\s*false/);
  assert.match(scriptText, /scanner_unavailable_is_not_pass:\s*true/);
  assert.match(scriptText, /raw_scanner_output_retained:\s*false/);
  assert.match(scriptText, /release_artifacts_ready/);
  assert.match(scriptText, /target_release_candidate_version/);
});

test("M4 external scanner qualification fails closed when required scanners are unavailable", async () => {
  try {
    await execFileAsync(process.execPath, [scriptPath.pathname], {
      env: {
        PATH: "/usr/bin:/bin",
        HOME: process.env.HOME,
        TMPDIR: process.env.TMPDIR,
      },
      maxBuffer: 1024 * 1024,
    });
    assert.fail("scanner qualification should fail closed");
  } catch (error) {
    assert.equal(error.code, 3);
    const body = JSON.parse(error.stdout);
    assert.equal(body.ok, false);
    assert.equal(body.status, "BLOCKED_EXTERNAL");
    assert.equal(body.blocked_not_passed, true);
    assert.equal(body.contains_external_scanner_reports, false);
    assert.ok(body.missing_required_tools.includes("trivy"));
    assert.ok(body.missing_required_tools.includes("grype"));
    assert.ok(body.missing_required_tools.includes("osv_scanner"));
    assert.ok(body.missing_required_tools.includes("semgrep"));
  }
});

test("M4 external scanner qualification rejects malformed release artifacts even when tools exist", async () => {
  const fixture = await createExternalScannerFixture({
    release_candidate_created: true,
    target_release_candidate_version: "1.0.0-rc.1",
    release_commit: "1234",
    image_digests: ["not-a-sha256-digest"],
    evidence_bundle_hash: "PENDING_RELEASE_CANDIDATE",
    offline_import_bundle: "PENDING_RELEASE_CANDIDATE",
  });
  try {
    await assert.rejects(
      runExternalScannerFixture(fixture),
      (error) => {
        assert.equal(error.code, 3);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.classification, "M4_EXTERNAL_SCANNER_QUALIFICATION_BLOCKED_RELEASE_CANDIDATE_ARTIFACT_MISSING");
        assert.deepEqual(body.missing_required_tools, []);
        assert.equal(body.release_candidate_status.release_artifacts_ready, false);
        assert.equal(body.release_candidate_status.image_digest_count, 1);
        assert.equal(body.release_candidate_status.evidence_bundle_hash_present, false);
        assert.equal(body.release_candidate_status.offline_import_bundle_present, false);
        assert.doesNotMatch(error.stdout, /not-a-sha256-digest/);
        assert.doesNotMatch(error.stdout, /PENDING_RELEASE_CANDIDATE/);
        return true;
      },
    );
  } finally {
    await rm(fixture.dir, { force: true, recursive: true });
  }
});

test("M4 external scanner qualification blocks scanner reports after exact artifacts and tools exist", async () => {
  const fixture = await createExternalScannerFixture();
  try {
    await assert.rejects(
      runExternalScannerFixture(fixture),
      (error) => {
        assert.equal(error.code, 3);
        const body = JSON.parse(error.stdout);

        assert.equal(body.ok, false);
        assert.equal(body.classification, "M4_EXTERNAL_SCANNER_QUALIFICATION_BLOCKED_SCANNER_REPORTS_MISSING");
        assert.deepEqual(body.missing_required_tools, []);
        assert.equal(body.release_candidate_status.release_artifacts_ready, true);
        assert.equal(body.release_candidate_status.image_digest_count, 1);
        assert.equal(body.release_candidate_status.evidence_bundle_hash_present, true);
        assert.equal(body.release_candidate_status.offline_import_bundle_present, true);
        assert.equal(body.contains_external_scanner_reports, false);
        assert.doesNotMatch(error.stdout, new RegExp(releaseImageDigests[0]));
        assert.doesNotMatch(error.stdout, new RegExp(evidenceBundleHash));
        return true;
      },
    );
  } finally {
    await rm(fixture.dir, { force: true, recursive: true });
  }
});

test("M4 external scanner qualification rejects external release evidence override", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hexshield-external-scanner-release-"));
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
        assert.match(error.stderr, /external scanner release input must stay inside repository/);
        assert.doesNotMatch(error.stderr, new RegExp(escapeRegExp(dir)));
        return true;
      },
    );
  } finally {
    await rm(dir, { force: true, recursive: true });
  }
});

async function createExternalScannerFixture(releaseOverrides = {}) {
  const dir = await mkdtemp(join(repoRoot, ".tmp-hexshield-external-scanner-"));
  const toolsDir = join(dir, "tools");
  const releasePath = join(dir, "release-candidate.json");
  await mkdir(toolsDir, { recursive: true });
  await writeJson(releasePath, {
    status: "RELEASE_CANDIDATE",
    release_candidate_created: true,
    target_release_candidate_version: "1.0.0-rc.1",
    release_commit: releaseCommit,
    image_digests: releaseImageDigests,
    evidence_bundle_hash: evidenceBundleHash,
    offline_import_bundle: "evidence/release/hexshield-v1-1.0.0-rc.1-airgap.tar",
    ...releaseOverrides,
  });
  await Promise.all(["trivy", "grype", "osv-scanner", "semgrep"].map(async (tool) => {
    const path = join(toolsDir, tool);
    await writeFile(path, `#!/bin/sh\necho "${tool} fixture version"\n`);
    await chmod(path, 0o755);
  }));
  return { dir, toolsDir, releasePath };
}

function runExternalScannerFixture(fixture) {
  return execFileAsync(process.execPath, [scriptPath.pathname], {
    env: {
      PATH: `${fixture.toolsDir}${delimiter}/usr/bin:/bin`,
      HOME: process.env.HOME,
      TMPDIR: process.env.TMPDIR,
      HEXSHIELD_M4_RELEASE_EVIDENCE_PATH: fixture.releasePath,
    },
    maxBuffer: 1024 * 1024,
  });
}

async function writeJson(path, value) {
  await writeFile(path, `${JSON.stringify(value, null, 2)}\n`);
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
