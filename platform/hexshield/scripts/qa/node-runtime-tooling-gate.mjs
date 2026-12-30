#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { repoRelativePath, resolveRepoInputPath } from "./repo-paths.mjs";

export const NPM_GLOBAL_TREE = "/usr/local/lib/node_modules/npm";
export const APPROVED_NODE_RUNTIME_DOCKERFILE = "deploy/docker/node-runtime.Dockerfile";
const COMPOSE_FILE = resolveRepoInputPath(
  process.env.HEXSHIELD_NODE_RUNTIME_COMPOSE_FILE ?? "deploy/compose/docker-compose.yml",
  "Node runtime Compose input",
);
const COMPOSE_FILE_DISPLAY = repoRelativePath(COMPOSE_FILE, "Node runtime Compose input");
const PACKAGE_MANAGER_COMMAND = /(^|[\s"',[])(npm|npx|yarn|pnpm|corepack)([\s"',\]]|$)/i;
const NODE_IMAGE_PATTERN = /(^|\/)node:[^@\s]+@sha256:[a-f0-9]{64}$/i;
const NODE_RUNTIME_IMAGE_PATTERN = /^hexshield\/node-runtime:[a-zA-Z0-9._-]+$/;
const PACKAGE_MANAGERS = Object.freeze(["npm", "npx", "yarn", "pnpm", "corepack"]);
const RUNTIME_PROBE_SCRIPT = `
const fs = require("node:fs");
const { spawnSync } = require("node:child_process");
const npmTree = ${JSON.stringify(NPM_GLOBAL_TREE)};
const packageManagers = ${JSON.stringify(PACKAGE_MANAGERS)};
const failures = [];
try {
  const stat = fs.statSync(npmTree);
  if (!stat.isDirectory()) {
    failures.push({ check: "npm_tree_directory", observed: "not_directory" });
  }
  const entries = fs.readdirSync(npmTree);
  if (entries.length !== 0) {
    failures.push({ check: "npm_tree_hidden_empty_tmpfs", observed: entries.slice(0, 5) });
  }
} catch (error) {
  failures.push({ check: "npm_tree_hidden_empty_tmpfs", observed: error.code || "stat_failed" });
}
for (const command of packageManagers) {
  const result = spawnSync(command, ["--version"], { encoding: "utf8", timeout: 2500 });
  if (result.status === 0) {
    failures.push({ check: "package_manager_unavailable", command });
  }
}
process.stdout.write(JSON.stringify({
  ok: failures.length === 0,
  npm_tree: npmTree,
  package_managers_checked: packageManagers,
  failures,
}));
process.exit(failures.length === 0 ? 0 : 1);
`;

export function analyzeComposeConfig(compose) {
  const nodeServices = getNodeServices(compose);

  const unapprovedImages = nodeServices
    .filter(({ service }) => !hasApprovedNodeRuntime(service))
    .map(({ name, service }) => ({
      service: name,
      image: service.image,
      dockerfile: normalizeDockerfilePath(service.build?.dockerfile),
    }));

  const packageManagerCommands = nodeServices
    .filter(({ service }) => commandUsesPackageManager(service.command) || commandUsesPackageManager(service.entrypoint))
    .map(({ name, service }) => ({
      service: name,
      command: safeCommand(service.command),
      entrypoint: safeCommand(service.entrypoint),
    }));

  const missingNpmTmpfs = nodeServices
    .filter(({ service }) => !hasNpmTreeTmpfs(service.tmpfs))
    .map(({ name }) => name);

  const checks = [
    {
      id: "node_runtime_services_detected",
      ok: nodeServices.length > 0,
      count: nodeServices.length,
    },
    {
      id: "node_runtime_images_use_approved_pinned_base",
      ok: unapprovedImages.length === 0,
      expected: "all Node runtime services use a digest-pinned Node image or the approved HexShield Node runtime build from a digest-pinned base",
      observed: unapprovedImages,
    },
    {
      id: "node_runtime_commands_do_not_use_package_managers",
      ok: packageManagerCommands.length === 0,
      expected: "Node runtime service command and entrypoint values do not invoke npm, npx, yarn, pnpm, or corepack",
      observed: packageManagerCommands,
    },
    {
      id: "node_runtime_npm_tree_hidden",
      ok: missingNpmTmpfs.length === 0,
      expected: `${NPM_GLOBAL_TREE} is hidden by a noexec tmpfs in every Node runtime service`,
      observed_missing_services: missingNpmTmpfs,
    },
  ];

  const ok = checks.every((check) => check.ok);
  return {
    schema_version: 1,
    ok,
    classification: ok ? "NODE_RUNTIME_TOOLING_CONTAINMENT_PASSED" : "NODE_RUNTIME_TOOLING_CONTAINMENT_FAILED",
    finding_id: "HS-SEC-0029",
    compose_path: COMPOSE_FILE_DISPLAY,
    node_service_count: nodeServices.length,
    npm_global_tree: NPM_GLOBAL_TREE,
    security_result: ok
      ? "Reference Node services do not launch package-manager tooling and hide the global npm package tree at runtime."
      : "Reference Node runtime tooling containment is incomplete.",
    finding_closed: false,
    production_gate_eligible: false,
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    contains_secret_material: false,
    checks,
  };
}

export function getNodeServices(compose) {
  const services = compose?.services ?? {};
  return Object.entries(services)
    .filter(([, service]) => isNodeRuntimeService(service))
    .map(([name, service]) => ({ name, service }));
}

export function isNodeRuntimeService(service) {
  return (
    (typeof service?.image === "string" && /(^|\/)node:/i.test(service.image))
    || normalizeDockerfilePath(service?.build?.dockerfile) === APPROVED_NODE_RUNTIME_DOCKERFILE
    || (typeof service?.image === "string" && NODE_RUNTIME_IMAGE_PATTERN.test(service.image))
  );
}

export function hasApprovedNodeRuntime(service) {
  if (typeof service?.image === "string" && NODE_IMAGE_PATTERN.test(service.image)) {
    return true;
  }
  if (
    typeof service?.image === "string"
    && NODE_RUNTIME_IMAGE_PATTERN.test(service.image)
    && normalizeDockerfilePath(service?.build?.dockerfile) === APPROVED_NODE_RUNTIME_DOCKERFILE
  ) {
    return dockerfileUsesPinnedNodeBase(service.build.dockerfile);
  }
  return false;
}

export function dockerfileUsesPinnedNodeBase(path = APPROVED_NODE_RUNTIME_DOCKERFILE) {
  try {
    return /^FROM\s+node:[^@\s]+@sha256:[a-f0-9]{64}\s*$/im.test(readFileSync(path, "utf8"));
  } catch {
    return false;
  }
}

export function hasNpmTreeTmpfs(tmpfs = []) {
  return tmpfs.some((entry) => {
    const value = typeof entry === "string" ? entry : String(entry?.target ?? "");
    return value === NPM_GLOBAL_TREE || value.startsWith(`${NPM_GLOBAL_TREE}:`);
  });
}

export function commandUsesPackageManager(command) {
  if (command == null) {
    return false;
  }
  if (Array.isArray(command)) {
    return command.some((part) => PACKAGE_MANAGER_COMMAND.test(String(part)));
  }
  return PACKAGE_MANAGER_COMMAND.test(String(command));
}

export function createRuntimeProbeArgs({ service, name }) {
  const args = [
    "run",
    "--rm",
    "--network",
    "none",
    "--read-only",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
    "--label",
    "com.hexshield.qa.project=node-runtime-tooling",
    "--label",
    `com.hexshield.qa.service=${name}`,
  ];

  if (service.user) {
    args.push("--user", String(service.user));
  }

  const memoryLimit = service.deploy?.resources?.limits?.memory;
  if (memoryLimit) {
    args.push("--memory", String(memoryLimit));
  }

  for (const entry of service.tmpfs ?? []) {
    const value = typeof entry === "string" ? entry : `${entry.target}:${entry.mode ?? "rw,noexec,nosuid"}`;
    args.push("--tmpfs", value);
  }

  args.push("--entrypoint", "node", service.image, "-e", RUNTIME_PROBE_SCRIPT);
  return args;
}

export function analyzeRuntimeResults(staticSummary, runtimeResults) {
  const runtimeCheck = {
    id: "node_runtime_package_managers_unavailable_in_containers",
    ok: runtimeResults.length > 0 && runtimeResults.every((result) => result.ok),
    expected: "npm, npx, yarn, pnpm, and corepack are unavailable when the rendered Node image starts with its runtime tmpfs",
    observed: runtimeResults.filter((result) => !result.ok),
  };
  const checks = [...staticSummary.checks, runtimeCheck];
  const ok = staticSummary.ok && runtimeCheck.ok;
  return {
    ...staticSummary,
    ok,
    runtime_probe_executed: true,
    runtime_node_service_count: runtimeResults.length,
    classification: ok
      ? "NODE_RUNTIME_TOOLING_RUNTIME_CONTAINMENT_PASSED"
      : "NODE_RUNTIME_TOOLING_RUNTIME_CONTAINMENT_FAILED",
    security_result: ok
      ? "Reference Node service images start with the rendered runtime tmpfs and package-manager tooling is unavailable in each runtime probe container."
      : "Reference Node runtime package-manager tooling is still reachable or runtime proof failed.",
    checks,
  };
}

function safeCommand(command) {
  if (command == null) {
    return null;
  }
  if (Array.isArray(command)) {
    return command.map((part) => String(part));
  }
  return String(command);
}

function renderComposeConfig() {
  const rendered = spawnSync(
    "docker",
    ["compose", "-f", COMPOSE_FILE, "--profile", "*", "config", "--format", "json"],
    {
      encoding: "utf8",
      env: {
        ...process.env,
        HEXSHIELD_DB_SECRET: process.env.HEXSHIELD_DB_SECRET ?? "compose-validation-placeholder",
      },
      maxBuffer: 10 * 1024 * 1024,
    },
  );

  if (rendered.status !== 0) {
    return {
      error: {
        schema_version: 1,
        ok: false,
        classification: "NODE_RUNTIME_TOOLING_COMPOSE_UNAVAILABLE",
        finding_id: "HS-SEC-0029",
        compose_path: COMPOSE_FILE_DISPLAY,
        finding_closed: false,
        production_gate_eligible: false,
        contains_live_hexdns_evidence: false,
        contains_human_qa_signoff: false,
        contains_secret_material: false,
        checks: [
          {
            id: "compose_config_rendered",
            ok: false,
            message: "Docker Compose configuration unavailable",
          },
        ],
      },
    };
  }

  return { compose: JSON.parse(rendered.stdout) };
}

function runRuntimeProbes(compose) {
  const buildResult = buildRuntimeImages(compose);
  if (!buildResult.ok) {
    return buildResult.results;
  }
  return getNodeServices(compose).map(({ name, service }) => {
    const result = spawnSync("docker", createRuntimeProbeArgs({ name, service }), {
      encoding: "utf8",
      maxBuffer: 1024 * 1024,
      timeout: 60000,
    });
    return {
      service: name,
      ok: result.status === 0 && parseProbeOutput(result.stdout).ok === true,
      status: result.status,
      probe: parseProbeOutput(result.stdout),
      failure_code: result.error?.code ?? (result.status === 0 ? undefined : "RUNTIME_PROBE_FAILED"),
      stderr_tail: safeTail(result.stderr),
    };
  });
}

function buildRuntimeImages(compose) {
  const buildServices = getNodeServices(compose)
    .filter(({ service }) => service.build)
    .map(({ name }) => name);
  if (buildServices.length === 0) {
    return { ok: true, results: [] };
  }
  const result = spawnSync("docker", ["compose", "-f", COMPOSE_FILE, "--profile", "*", "build", ...buildServices], {
    encoding: "utf8",
    env: {
      ...process.env,
      HEXSHIELD_DB_SECRET: process.env.HEXSHIELD_DB_SECRET ?? "compose-validation-placeholder",
    },
    maxBuffer: 10 * 1024 * 1024,
    timeout: 300000,
  });
  if (result.status === 0) {
    return { ok: true, results: [] };
  }
  return {
    ok: false,
    results: buildServices.map((service) => ({
      service,
      ok: false,
      status: result.status,
      failure_code: result.error?.code ?? "NODE_RUNTIME_IMAGE_BUILD_FAILED",
      stderr_tail: safeTail(result.stderr),
    })),
  };
}

function parseProbeOutput(stdout) {
  try {
    return JSON.parse(String(stdout).trim());
  } catch {
    return { ok: false, parse_error: "runtime_probe_output_not_json" };
  }
}

function safeTail(value) {
  return String(value ?? "")
    .replaceAll(/(password|secret|token|authorization|private[_ -]?key)[=: ]+[^\s]+/gi, "$1=REDACTED")
    .split("\n")
    .filter(Boolean)
    .slice(-4)
    .join("\n");
}

function normalizeDockerfilePath(value) {
  return String(value ?? "").replaceAll("\\", "/").replace(/^(\.\.\/)+/, "");
}

function main() {
  const runtime = process.argv.includes("--runtime");
  const rendered = renderComposeConfig();
  let summary = rendered.error ?? analyzeComposeConfig(rendered.compose);
  if (!rendered.error && runtime && summary.ok) {
    summary = analyzeRuntimeResults(summary, runRuntimeProbes(rendered.compose));
  }
  process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  process.exit(summary.ok ? 0 : 1);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main();
}
