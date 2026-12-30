import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const composePath = new URL("../deploy/compose/docker-compose.yml", import.meta.url);
const dockerfilePath = new URL("../deploy/docker/step-ca.Dockerfile", import.meta.url);
const gatePath = "scripts/qa/step-ca-advisory-gate.mjs";

test("step-ca advisory gate accepts the approved patched-Go rebuild configuration", async () => {
  const { stdout } = await execFileAsync("node", [gatePath], { cwd: repoRoot });
  const summary = JSON.parse(stdout);

  assert.equal(summary.ok, true);
  assert.equal(summary.classification, "APPROVED_REBUILD_CONFIGURED");
  assert.equal(summary.finding_closed, false);
  assert.equal(summary.production_gate_eligible, false);
  assert.equal(summary.contains_secret_material, false);
  assert.equal(summary.checks.find((check) => check.id === "step_ca_not_host_published").ok, true);
  assert.equal(summary.checks.find((check) => check.id === "step_ca_builder_base_pinned").ok, true);
  assert.equal(summary.checks.find((check) => check.id === "step_ca_runtime_base_pinned").ok, true);
  assert.equal(summary.checks.find((check) => check.id === "runtime_binaries_replaced_from_builder").ok, true);
  assert.equal(summary.checks.find((check) => check.id === "affected_step_kms_plugin_removed").ok, true);
  assert.deepEqual(summary.closure_remaining, ["independent retest", "QA/UAT and production approval"]);
});

test("step-ca advisory gate rejects host-published step-ca ports", async () => {
  const tempDir = await mkdtemp(join(repoRoot, ".tmp-hexshield-step-ca-gate-test-"));
  const tempCompose = join(tempDir, "docker-compose.yml");
  try {
    const compose = await readFile(composePath, "utf8");
    await writeFile(
      tempCompose,
      compose.replace('    user: "step"', '    ports:\n      - "127.0.0.1:19000:9000"\n    user: "step"'),
    );

    const result = await runGateExpectingFailure({ composeFile: tempCompose });
    assert.equal(result.status, 1);
    assert.equal(result.summary.ok, false);
    assert.ok(result.summary.compose_path.startsWith(".tmp-hexshield-step-ca-gate-test-"));
    assert.doesNotMatch(JSON.stringify(result.summary), new RegExp(escapeRegExp(repoRoot)));
    assert.equal(result.summary.checks.find((check) => check.id === "step_ca_not_host_published").ok, false);
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

test("step-ca advisory gate rejects digestless step-ca build bases", async () => {
  const tempDir = await mkdtemp(join(repoRoot, ".tmp-hexshield-step-ca-gate-test-"));
  const tempDockerfile = join(tempDir, "step-ca.Dockerfile");
  try {
    const dockerfile = await readFile(dockerfilePath, "utf8");
    await writeFile(
      tempDockerfile,
      dockerfile.replace(
        "smallstep/step-ca:0.30.2@sha256:a2b17872915c193259b75a5474c398326f41bd199f0842093e52cf4182bc8270",
        "smallstep/step-ca:0.30.2",
      ),
    );

    const result = await runGateExpectingFailure({ dockerfile: tempDockerfile });
    assert.equal(result.status, 1);
    assert.equal(result.summary.ok, false);
    assert.ok(result.summary.dockerfile_path.startsWith(".tmp-hexshield-step-ca-gate-test-"));
    assert.doesNotMatch(JSON.stringify(result.summary), new RegExp(escapeRegExp(repoRoot)));
    assert.equal(result.summary.checks.find((check) => check.id === "step_ca_runtime_base_pinned").ok, false);
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

async function runGateExpectingFailure({ composeFile, dockerfile } = {}) {
  try {
    await execFileAsync("node", [gatePath], {
      cwd: repoRoot,
      env: {
        ...process.env,
        ...(composeFile ? { HEXSHIELD_STEP_CA_COMPOSE_FILE: composeFile } : {}),
        ...(dockerfile ? { HEXSHIELD_STEP_CA_DOCKERFILE: dockerfile } : {}),
      },
    });
    throw new Error("gate unexpectedly passed");
  } catch (error) {
    const summary = JSON.parse(error.stdout);
    return {
      status: error.code,
      summary,
    };
  }
}

test("step-ca advisory gate rejects missing patched Go builder pin", async () => {
  const tempDir = await mkdtemp(join(repoRoot, ".tmp-hexshield-step-ca-gate-test-"));
  const tempDockerfile = join(tempDir, "step-ca.Dockerfile");
  try {
    const dockerfile = await readFile(dockerfilePath, "utf8");
    await writeFile(
      tempDockerfile,
      dockerfile.replace(
        "golang:1.26.2-alpine@sha256:f85330846cde1e57ca9ec309382da3b8e6ae3ab943d2739500e08c86393a21b1",
        "golang:1.26.1-alpine@sha256:f85330846cde1e57ca9ec309382da3b8e6ae3ab943d2739500e08c86393a21b1",
      ),
    );

    const result = await runGateExpectingFailure({ dockerfile: tempDockerfile });
    assert.equal(result.status, 1);
    assert.equal(result.summary.ok, false);
    assert.ok(result.summary.dockerfile_path.startsWith(".tmp-hexshield-step-ca-gate-test-"));
    assert.doesNotMatch(JSON.stringify(result.summary), new RegExp(escapeRegExp(repoRoot)));
    assert.equal(result.summary.checks.find((check) => check.id === "step_ca_builder_base_pinned").ok, false);
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

test("step-ca advisory gate rejects keeping the affected unused KMS plugin", async () => {
  const tempDir = await mkdtemp(join(repoRoot, ".tmp-hexshield-step-ca-gate-test-"));
  const tempDockerfile = join(tempDir, "step-ca.Dockerfile");
  try {
    const dockerfile = await readFile(dockerfilePath, "utf8");
    await writeFile(
      tempDockerfile,
      dockerfile.replace("RUN if [ -e /usr/local/bin/step-kms-plugin ]; then rm /usr/local/bin/step-kms-plugin; fi \\\n    && ", "RUN "),
    );

    const result = await runGateExpectingFailure({ dockerfile: tempDockerfile });
    assert.equal(result.status, 1);
    assert.equal(result.summary.ok, false);
    assert.ok(result.summary.dockerfile_path.startsWith(".tmp-hexshield-step-ca-gate-test-"));
    assert.doesNotMatch(JSON.stringify(result.summary), new RegExp(escapeRegExp(repoRoot)));
    assert.equal(result.summary.checks.find((check) => check.id === "affected_step_kms_plugin_removed").ok, false);
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

test("step-ca advisory gate rejects external Compose and Dockerfile overrides", async () => {
  const tempDir = await mkdtemp(join("/tmp", "hexshield-step-ca-gate-external-"));
  const tempCompose = join(tempDir, "docker-compose.yml");
  const tempDockerfile = join(tempDir, "step-ca.Dockerfile");
  try {
    await writeFile(tempCompose, "services: {}\n");
    await writeFile(tempDockerfile, "FROM scratch\n");

    await assert.rejects(
      execFileAsync("node", [gatePath], {
        cwd: repoRoot,
        env: {
          ...process.env,
          HEXSHIELD_STEP_CA_COMPOSE_FILE: tempCompose,
        },
      }),
      (error) => {
        assert.equal(error.code, 1);
        assert.match(error.stderr, /step-ca advisory Compose input must stay inside repository/);
        assert.doesNotMatch(error.stderr, new RegExp(escapeRegExp(tempDir)));
        return true;
      },
    );

    await assert.rejects(
      execFileAsync("node", [gatePath], {
        cwd: repoRoot,
        env: {
          ...process.env,
          HEXSHIELD_STEP_CA_DOCKERFILE: tempDockerfile,
        },
      }),
      (error) => {
        assert.equal(error.code, 1);
        assert.match(error.stderr, /step-ca advisory Dockerfile input must stay inside repository/);
        assert.doesNotMatch(error.stderr, new RegExp(escapeRegExp(tempDir)));
        return true;
      },
    );
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
