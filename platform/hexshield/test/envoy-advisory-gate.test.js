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
const gatePath = "scripts/qa/envoy-advisory-gate.mjs";
const patchedReference = "envoyproxy/envoy:v1.38.3@sha256:5f7c43e1147412fdb3af578c651c67478a3df818eae89d2261e707e06c209cdb";
const oldAffectedReference = "envoyproxy/envoy:v1.38.0@sha256:8146b97ee61a42cd216514709e4e3198af75f014974e3d9f310aef9c901fcbdf";

test("Envoy advisory gate accepts only the patched digest-pinned gateway image", async () => {
  const { stdout } = await execFileAsync("node", [gatePath], {
    cwd: repoRoot,
  });
  const summary = JSON.parse(stdout);

  assert.equal(summary.ok, true);
  assert.equal(summary.classification, "PASSED");
  assert.equal(summary.image_reference, patchedReference);
  assert.equal(summary.advisory.id, "GHSA-f8x4-rw5x-f3r7");
  assert.equal(summary.contains_secret_material, false);
  assert.equal(summary.checks.every((check) => check.ok === true), true);
});

test("Envoy advisory gate rejects the vulnerable 1.38.0 gateway pin", async () => {
  const tempDir = await mkdtemp(join(repoRoot, ".tmp-hexshield-envoy-gate-test-"));
  const tempCompose = join(tempDir, "docker-compose.yml");
  try {
    const compose = await readFile(composePath, "utf8");
    await writeFile(tempCompose, compose.replace(patchedReference, oldAffectedReference));

    const result = await runGateExpectingFailure(tempCompose);
    assert.equal(result.status, 1);
    assert.equal(result.summary.ok, false);
    assert.equal(result.summary.classification, "FAILED");
    assert.ok(result.summary.compose_path.startsWith(".tmp-hexshield-envoy-gate-test-"));
    assert.doesNotMatch(JSON.stringify(result.summary), new RegExp(escapeRegExp(repoRoot)));
    assert.equal(
      result.summary.checks.find((check) => check.id === "affected_1_38_line_rejected").ok,
      false,
    );
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

test("Envoy advisory gate rejects mutable or digestless gateway images", async () => {
  const tempDir = await mkdtemp(join(repoRoot, ".tmp-hexshield-envoy-gate-test-"));
  const tempCompose = join(tempDir, "docker-compose.yml");
  try {
    const compose = await readFile(composePath, "utf8");
    await writeFile(tempCompose, compose.replace(patchedReference, "envoyproxy/envoy:v1.38.3"));

    const result = await runGateExpectingFailure(tempCompose);
    assert.equal(result.status, 1);
    assert.equal(result.summary.ok, false);
    assert.ok(result.summary.compose_path.startsWith(".tmp-hexshield-envoy-gate-test-"));
    assert.doesNotMatch(JSON.stringify(result.summary), new RegExp(escapeRegExp(repoRoot)));
    assert.equal(
      result.summary.checks.find((check) => check.id === "immutable_digest_pin").ok,
      false,
    );
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

test("Envoy advisory gate rejects external Compose overrides", async () => {
  const tempDir = await mkdtemp(join("/tmp", "hexshield-envoy-gate-external-"));
  const tempCompose = join(tempDir, "docker-compose.yml");
  try {
    await writeFile(tempCompose, "services: {}\n");

    await assert.rejects(
      execFileAsync("node", [gatePath], {
        cwd: repoRoot,
        env: {
          ...process.env,
          HEXSHIELD_ENVOY_COMPOSE_FILE: tempCompose,
        },
      }),
      (error) => {
        assert.equal(error.code, 1);
        assert.match(error.stderr, /Envoy advisory Compose input must stay inside repository/);
        assert.doesNotMatch(error.stderr, new RegExp(escapeRegExp(tempDir)));
        return true;
      },
    );
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

async function runGateExpectingFailure(composeFile) {
  try {
    await execFileAsync("node", [gatePath], {
      cwd: repoRoot,
      env: {
        ...process.env,
        HEXSHIELD_ENVOY_COMPOSE_FILE: composeFile,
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

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
