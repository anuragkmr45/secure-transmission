#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, unlinkSync } from "node:fs";
import { basename, resolve } from "node:path";
import { redactObject } from "../../internal/logging/redaction.js";

export const DEFAULT_COMPOSE_FILE = "deploy/compose/docker-compose.yml";
export const DEFAULT_PROJECTS = Object.freeze(["hexshield-cp1", "hexshield-cp2", "hexshield-cp3"]);
export const DEFAULT_TEMP_FILES = Object.freeze([
  "/tmp/hexshield-cp2-root-ca.crt",
  "/private/tmp/hexshield-cp2-root-ca.crt",
  "/tmp/hexshield-cp3-root-ca.crt",
  "/private/tmp/hexshield-cp3-root-ca.crt",
]);
export const CLEANUP_COMPOSE_ENV = Object.freeze({
  HEXSHIELD_DB_SECRET: "hexshield-cleanup-placeholder",
});

const CLEANUP_PROFILES = Object.freeze([
  "pki",
  "gateway",
  "identity",
  "observability",
  "integration-hexdns",
  "qa",
  "failure-test",
  "airgap",
]);

export function parseCleanupArgs(argv) {
  const options = {
    dryRun: false,
    composeFile: DEFAULT_COMPOSE_FILE,
    projects: [],
    tempFiles: [...DEFAULT_TEMP_FILES],
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--dry-run") {
      options.dryRun = true;
    } else if (arg === "--compose-file") {
      options.composeFile = requireValue(argv, ++index, arg);
    } else if (arg === "--project") {
      options.projects.push(requireValue(argv, ++index, arg));
    } else if (arg === "--temp-file") {
      options.tempFiles.push(requireValue(argv, ++index, arg));
    } else if (arg === "--help" || arg === "-h") {
      options.help = true;
    } else {
      throw new Error(`unknown cleanup argument: ${arg}`);
    }
  }

  if (options.projects.length === 0) {
    options.projects = [...DEFAULT_PROJECTS];
  }

  return options;
}

export function isSafeComposeProject(project) {
  return /^hexshield-[a-z0-9][a-z0-9-]*$/.test(String(project));
}

export function assertSafeComposeProject(project) {
  if (!isSafeComposeProject(project)) {
    throw new Error(`refusing non-HexShield Docker Compose project: ${project}`);
  }
  return project;
}

export function assertSafeTempFilePath(path) {
  const resolved = resolve(path);
  const allowedRoot = resolved.startsWith("/tmp/") || resolved.startsWith("/private/tmp/");
  if (!allowedRoot || !basename(resolved).startsWith("hexshield-")) {
    throw new Error(`refusing cleanup path outside HexShield temporary scope: ${path}`);
  }
  return resolved;
}

export function createDockerComposeDownCommand({ composeFile = DEFAULT_COMPOSE_FILE, project }) {
  assertSafeComposeProject(project);
  return {
    command: "docker",
    args: [
      "compose",
      "-f",
      composeFile,
      "-p",
      project,
      ...CLEANUP_PROFILES.flatMap((profile) => ["--profile", profile]),
      "down",
      "--remove-orphans",
      "-v",
    ],
  };
}

export function createCleanupPlan(options = {}) {
  const projects = (options.projects?.length ? options.projects : DEFAULT_PROJECTS).map(assertSafeComposeProject);
  const tempFiles = (options.tempFiles ?? DEFAULT_TEMP_FILES).map(assertSafeTempFilePath);

  return {
    compose: projects.map((project) => ({
      project,
      ...createDockerComposeDownCommand({ composeFile: options.composeFile ?? DEFAULT_COMPOSE_FILE, project }),
    })),
    tempFiles,
  };
}

export function runCleanup(options = {}) {
  const plan = createCleanupPlan(options);
  const composeResults = [];
  const tempFileResults = [];
  const composeEnv = createCleanupEnvironment(options.env ?? process.env);

  for (const step of plan.compose) {
    if (options.dryRun === true) {
      composeResults.push({ project: step.project, action: "dry-run", command: step.command, args: step.args });
      continue;
    }

    const result = spawnSync(step.command, step.args, { encoding: "utf8", env: composeEnv });
    composeResults.push({
      project: step.project,
      action: "docker-compose-down",
      status: result.status,
      ok: result.status === 0,
      error: result.error ? redactObject(result.error) : undefined,
      stderr: result.stderr ? redactObject(result.stderr) : "",
    });
  }

  for (const tempFile of plan.tempFiles) {
    if (options.dryRun === true) {
      tempFileResults.push({ path: tempFile, action: "dry-run" });
      continue;
    }
    if (!existsSync(tempFile)) {
      tempFileResults.push({ path: tempFile, action: "missing" });
      continue;
    }
    if (!lstatSync(tempFile).isFile()) {
      throw new Error(`refusing to remove non-file cleanup path: ${tempFile}`);
    }
    unlinkSync(tempFile);
    tempFileResults.push({ path: tempFile, action: "removed" });
  }

  const ok = composeResults.every((result) => result.action === "dry-run" || result.ok === true);
  return {
    ok,
    dry_run: options.dryRun === true,
    scope: "hexshield-project-only",
    compose_projects: composeResults,
    temp_files: tempFileResults,
  };
}

export function createCleanupEnvironment(baseEnv = process.env) {
  return {
    ...baseEnv,
    HEXSHIELD_DB_SECRET: baseEnv.HEXSHIELD_DB_SECRET || CLEANUP_COMPOSE_ENV.HEXSHIELD_DB_SECRET,
  };
}

function requireValue(argv, index, flag) {
  const value = argv[index];
  if (!value || value.startsWith("--")) {
    throw new Error(`${flag} requires a value`);
  }
  return value;
}

function printHelp() {
  console.log(`HexShield development cleanup

Usage:
  npm run dev:clean -- [--dry-run] [--project hexshield-cp3] [--temp-file /tmp/hexshield-...]

Stops only HexShield-scoped Docker Compose projects, removes their project-scoped
volumes with compose down -v, and deletes only explicitly allowed temporary
files under /tmp or /private/tmp whose basename starts with hexshield-.
`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    const options = parseCleanupArgs(process.argv.slice(2));
    if (options.help) {
      printHelp();
      process.exit(0);
    }
    const result = runCleanup(options);
    console.log(JSON.stringify(redactObject(result), null, 2));
    process.exitCode = result.ok ? 0 : 1;
  } catch (error) {
    console.error(JSON.stringify(redactObject({ ok: false, error }), null, 2));
    process.exitCode = 2;
  }
}
