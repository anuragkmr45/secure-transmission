import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import {
  APPROVED_NODE_RUNTIME_DOCKERFILE,
  NPM_GLOBAL_TREE,
  analyzeComposeConfig,
  analyzeRuntimeResults,
  commandUsesPackageManager,
  createRuntimeProbeArgs,
  dockerfileUsesPinnedNodeBase,
  getNodeServices,
  hasApprovedNodeRuntime,
} from "../scripts/qa/node-runtime-tooling-gate.mjs";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const pinnedNodeImage = "node:24-alpine@sha256:a0b9bf06e4e6193cf7a0f58816cc935ff8c2a908f81e6f1a95432d679c54fbfd";
const approvedRuntimeImage = "hexshield/node-runtime:0.17.2-s17c";
const npmHideTmpfs = `${NPM_GLOBAL_TREE}:rw,noexec,nosuid,nodev,size=64k,mode=0555`;

test("node runtime tooling gate accepts direct node services with npm tree hidden", () => {
  const summary = analyzeComposeConfig({
    services: {
      "hexshield-api": {
        image: approvedRuntimeImage,
        build: { dockerfile: APPROVED_NODE_RUNTIME_DOCKERFILE },
        command: ["node", "services/api/server.js"],
        tmpfs: ["/tmp:rw,noexec,nosuid,size=32m,mode=1777", npmHideTmpfs],
      },
      "hexshield-pki-init": {
        image: approvedRuntimeImage,
        build: { dockerfile: APPROVED_NODE_RUNTIME_DOCKERFILE },
        command: ["sh", "-c", "mkdir -p /var/lib/hexshield/pki && chmod 0755 /var/lib/hexshield/pki"],
        tmpfs: [npmHideTmpfs],
      },
    },
  });

  assert.equal(summary.ok, true);
  assert.equal(summary.classification, "NODE_RUNTIME_TOOLING_CONTAINMENT_PASSED");
  assert.equal(summary.finding_closed, false);
  assert.equal(summary.production_gate_eligible, false);
  assert.equal(summary.node_service_count, 2);
});

test("node runtime tooling gate rejects package-manager service commands", () => {
  const summary = analyzeComposeConfig({
    services: {
      "hexshield-api": {
        image: pinnedNodeImage,
        command: ["npm", "start"],
        tmpfs: [npmHideTmpfs],
      },
    },
  });

  assert.equal(summary.ok, false);
  assert.equal(summary.checks.find((check) => check.id === "node_runtime_commands_do_not_use_package_managers").ok, false);
});

test("node runtime tooling gate rejects missing npm tree hiding", () => {
  const summary = analyzeComposeConfig({
    services: {
      "hexshield-api": {
        image: pinnedNodeImage,
        command: ["node", "services/api/server.js"],
        tmpfs: ["/tmp:rw,noexec,nosuid,size=32m,mode=1777"],
      },
    },
  });

  assert.equal(summary.ok, false);
  assert.equal(summary.checks.find((check) => check.id === "node_runtime_npm_tree_hidden").ok, false);
});

test("node runtime tooling gate rejects digestless node images", () => {
  const summary = analyzeComposeConfig({
    services: {
      "hexshield-api": {
        image: "node:24-alpine",
        command: ["node", "services/api/server.js"],
        tmpfs: [npmHideTmpfs],
      },
    },
  });

  assert.equal(summary.ok, false);
  assert.equal(summary.checks.find((check) => check.id === "node_runtime_images_use_approved_pinned_base").ok, false);
});

test("package manager detection covers shell fragments and argv values", () => {
  assert.equal(commandUsesPackageManager(["sh", "-c", "npm run start"]), true);
  assert.equal(commandUsesPackageManager("npx some-tool"), true);
  assert.equal(commandUsesPackageManager(["node", "services/api/server.js"]), false);
});

test("runtime probe args preserve rendered service hardening", () => {
  const args = createRuntimeProbeArgs({
    name: "hexshield-api",
    service: {
      image: approvedRuntimeImage,
      user: "1000:1000",
      tmpfs: ["/tmp:rw,noexec,nosuid,size=32m,mode=1777", npmHideTmpfs],
      deploy: { resources: { limits: { memory: "256M" } } },
    },
  });

  assert.deepEqual(args.slice(0, 2), ["run", "--rm"]);
  assert.ok(args.includes("--network"));
  assert.ok(args.includes("none"));
  assert.ok(args.includes("--read-only"));
  assert.ok(args.includes("--cap-drop"));
  assert.ok(args.includes("ALL"));
  assert.ok(args.includes("--security-opt"));
  assert.ok(args.includes("no-new-privileges:true"));
  assert.ok(args.includes("--user"));
  assert.ok(args.includes("1000:1000"));
  assert.ok(args.includes("--memory"));
  assert.ok(args.includes("256M"));
  assert.ok(args.includes("--tmpfs"));
  assert.ok(args.includes(npmHideTmpfs));
  assert.ok(args.includes("--entrypoint"));
  assert.ok(args.includes("node"));
  assert.ok(args.includes(approvedRuntimeImage));
});

test("runtime result classification requires every Node service probe to pass", () => {
  const staticSummary = analyzeComposeConfig({
    services: {
      "hexshield-api": {
        image: approvedRuntimeImage,
        build: { dockerfile: APPROVED_NODE_RUNTIME_DOCKERFILE },
        command: ["node", "services/api/server.js"],
        tmpfs: [npmHideTmpfs],
      },
      "hexshield-worker": {
        image: approvedRuntimeImage,
        build: { dockerfile: APPROVED_NODE_RUNTIME_DOCKERFILE },
        command: ["node", "services/worker/worker.js"],
        tmpfs: [npmHideTmpfs],
      },
    },
  });

  assert.equal(getNodeServices({ services: { "hexshield-api": { image: pinnedNodeImage } } }).length, 1);

  const passed = analyzeRuntimeResults(staticSummary, [
    { service: "hexshield-api", ok: true },
    { service: "hexshield-worker", ok: true },
  ]);
  assert.equal(passed.ok, true);
  assert.equal(passed.classification, "NODE_RUNTIME_TOOLING_RUNTIME_CONTAINMENT_PASSED");
  assert.equal(passed.runtime_node_service_count, 2);

  const failed = analyzeRuntimeResults(staticSummary, [
    { service: "hexshield-api", ok: true },
    { service: "hexshield-worker", ok: false, failure_code: "RUNTIME_PROBE_FAILED" },
  ]);
  assert.equal(failed.ok, false);
  assert.equal(failed.classification, "NODE_RUNTIME_TOOLING_RUNTIME_CONTAINMENT_FAILED");
  assert.equal(
    failed.checks.find((check) => check.id === "node_runtime_package_managers_unavailable_in_containers").ok,
    false,
  );
});

test("approved HexShield Node runtime requires the pinned-base Dockerfile", () => {
  assert.equal(dockerfileUsesPinnedNodeBase(APPROVED_NODE_RUNTIME_DOCKERFILE), true);
  assert.equal(
    hasApprovedNodeRuntime({
      image: approvedRuntimeImage,
      build: { dockerfile: APPROVED_NODE_RUNTIME_DOCKERFILE },
    }),
    true,
  );
  assert.equal(
    hasApprovedNodeRuntime({
      image: approvedRuntimeImage,
      build: { dockerfile: "deploy/docker/other.Dockerfile" },
    }),
    false,
  );
});

test("node runtime tooling gate rejects external Compose overrides", async () => {
  const tempDir = await mkdtemp(join(tmpdir(), "hexshield-node-runtime-external-"));
  const tempCompose = join(tempDir, "docker-compose.yml");
  try {
    await writeFile(tempCompose, "services: {}\n");

    await assert.rejects(
      execFileAsync(process.execPath, ["scripts/qa/node-runtime-tooling-gate.mjs"], {
        cwd: repoRoot,
        env: {
          ...process.env,
          HEXSHIELD_NODE_RUNTIME_COMPOSE_FILE: tempCompose,
        },
      }),
      (error) => {
        assert.equal(error.code, 1);
        assert.match(error.stderr, /Node runtime Compose input must stay inside repository/);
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
