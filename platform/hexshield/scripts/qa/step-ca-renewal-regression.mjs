#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { redactObject, redactSensitive } from "../../internal/logging/redaction.js";

export const DEFAULT_PROJECT = "hexshield-stepca-renewal";
export const DEFAULT_COMPOSE_FILE = "deploy/compose/docker-compose.yml";
export const DEFAULT_ROOT_CA_PATH = join(tmpdir(), `hexshield-step-ca-renewal-root-ca-${process.pid}.crt`);
export const DEFAULT_CONTROL_CERT_PATH = join(tmpdir(), `hexshield-step-ca-renewal-control-${process.pid}.crt`);
export const DEFAULT_CONTROL_KEY_PATH = join(tmpdir(), `hexshield-step-ca-renewal-control-${process.pid}.key`);

const DEFAULT_ENV = Object.freeze({
  HEXSHIELD_DB_SECRET: "hexshield-local-dev-only",
  HEXSHIELD_CP2_ISSUANCE_ENABLED: "true",
  HEXSHIELD_CP2_SMOKE_ID: "hxv1-m2-019-renewal",
});

export function createRegressionSteps({
  project = DEFAULT_PROJECT,
  composeFile = DEFAULT_COMPOSE_FILE,
  rootCaPath = DEFAULT_ROOT_CA_PATH,
  controlCertPath = DEFAULT_CONTROL_CERT_PATH,
  controlKeyPath = DEFAULT_CONTROL_KEY_PATH,
} = {}) {
  assertSafeProject(project);
  const compose = (...args) => ["compose", "-f", composeFile, "-p", project, ...args];
  return [
    {
      id: "prepare_pki_dev",
      command: "node",
      args: ["scripts/cp2/prepare-pki-dev.mjs"],
      timeoutMs: 30000,
    },
    {
      id: "prepare_probe_auth",
      command: "node",
      args: ["scripts/cp3/prepare-dev-auth.mjs"],
      timeoutMs: 30000,
    },
    {
      id: "cleanup_before",
      command: "docker",
      args: compose("--profile", "pki", "--profile", "gateway", "down", "--remove-orphans", "-v"),
      timeoutMs: 120000,
      cleanup: true,
    },
    {
      id: "start_pki_stack",
      command: "docker",
      args: compose(
        "--profile",
        "pki",
        "up",
        "-d",
        "--force-recreate",
        "--wait",
        "--wait-timeout",
        "180",
        "hexshield-db",
        "hexshield-api",
        "hexshield-worker",
        "hexshield-hexdns-fixture",
        "hexshield-step-ca",
      ),
      timeoutMs: 300000,
    },
    {
      id: "cp2_issuance_smoke",
      command: "node",
      args: ["scripts/cp2/compose-smoke.mjs"],
      timeoutMs: 120000,
    },
    {
      id: "prepare_gateway_material",
      command: "docker",
      args: compose(
        "--profile",
        "pki",
        "exec",
        "-T",
        "hexshield-worker",
        "node",
        "scripts/cp3/prepare-backend-mtls.mjs",
      ),
      timeoutMs: 180000,
    },
    {
      id: "start_gateway_stack",
      command: "docker",
      args: compose(
        "--profile",
        "gateway",
        "up",
        "-d",
        "--force-recreate",
        "--wait",
        "--wait-timeout",
        "180",
        "hexshield-test-backend",
        "hexshield-xds",
        "hexshield-sds",
        "envoy-gateway-a",
        "hexshield-probe",
      ),
      timeoutMs: 300000,
    },
    {
      id: "copy_root_ca",
      command: "docker",
      args: compose(
        "--profile",
        "pki",
        "cp",
        "hexshield-step-ca:/home/step/certs/root_ca.crt",
        rootCaPath,
      ),
      timeoutMs: 30000,
    },
    {
      id: "copy_control_client_cert",
      command: "docker",
      args: compose(
        "--profile",
        "pki",
        "cp",
        "hexshield-worker:/var/lib/hexshield/pki/live/control-plane.hexshield.test/control-plane-client.crt",
        controlCertPath,
      ),
      timeoutMs: 30000,
    },
    {
      id: "copy_control_client_key",
      command: "docker",
      args: compose(
        "--profile",
        "pki",
        "cp",
        "hexshield-worker:/var/lib/hexshield/pki/live/control-plane.hexshield.test/control-plane-client.key",
        controlKeyPath,
      ),
      timeoutMs: 30000,
    },
    {
      id: "cp5_renewed_sds_runtime",
      command: "node",
      args: ["scripts/cp5/renewed-sds-runtime-smoke.mjs"],
      timeoutMs: 120000,
      env: {
        HEXSHIELD_CP3_ROOT_CA: rootCaPath,
        HEXSHIELD_CP3_CONTROL_CERT: controlCertPath,
        HEXSHIELD_CP3_CONTROL_KEY: controlKeyPath,
      },
    },
  ];
}

export function analyzeRegressionResults({
  steps,
  results,
  cleanupResult = null,
  rootCaRemoved = false,
  controlCertRemoved = false,
  controlKeyRemoved = false,
}) {
  const byId = new Map(results.map((result) => [result.id, result]));
  const required = steps.filter((step) => step.cleanup !== true);
  const commandOk = required.every((step) => byId.get(step.id)?.status === 0);
  const renewal = parseJsonOutput(byId.get("cp5_renewed_sds_runtime")?.stdout);
  const renewalOk = renewal?.ok === true &&
    renewal.live_served_serial_matches_renewed_certificate === true &&
    renewal.served_serial_changed_after_renewal === true &&
    renewal.serial_retained_after_invalid_renewed_sds === true &&
    renewal.raw_private_key_returned === false &&
    renewal.key_reference_returned === false;
  const ok = commandOk &&
    renewalOk &&
    rootCaRemoved === true &&
    controlCertRemoved === true &&
    controlKeyRemoved === true;

  return {
    schema_version: 1,
    ok,
    classification: ok ? "STEP_CA_RENEWAL_REGRESSION_PASSED" : "STEP_CA_RENEWAL_REGRESSION_FAILED",
    finding_id: "HS-SEC-0026",
    verification_level: ok ? "DEV_FULL" : "DEV_PARTIAL",
    qa_status: "QA_PENDING",
    step_ca_image: "hexshield/step-ca:0.30.2-go1.26.2-s17c",
    runtime_scope: "local Docker reference stack with HexDNS DNS-01 fixture and rebuilt step-ca image",
    evidence: {
      cp2_issuance_passed: byId.get("cp2_issuance_smoke")?.status === 0,
      gateway_material_prepared: byId.get("prepare_gateway_material")?.status === 0,
      renewed_sds_runtime_passed: renewalOk,
      live_served_serial_matches_renewed_certificate:
        renewal?.live_served_serial_matches_renewed_certificate === true,
      served_serial_changed_after_renewal: renewal?.served_serial_changed_after_renewal === true,
      serial_retained_after_invalid_renewed_sds: renewal?.serial_retained_after_invalid_renewed_sds === true,
      raw_private_key_returned: renewal?.raw_private_key_returned === true,
      key_reference_returned: renewal?.key_reference_returned === true,
      cleanup_compose_down_ok: cleanupResult?.status === 0,
      root_ca_copy_removed: rootCaRemoved,
      control_client_cert_removed: controlCertRemoved,
      control_client_key_removed: controlKeyRemoved,
    },
    commands: results.map(safeCommandSummary),
    cleanup: cleanupResult ? safeCommandSummary(cleanupResult) : null,
    closure_remaining: [
      "independent retest",
      "QA/UAT and production approval",
    ],
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    production_gate_eligible: false,
  };
}

function runRegression({ project, composeFile, rootCaPath, dryRun = false, runner = spawnSync } = {}) {
  const controlCertPath = DEFAULT_CONTROL_CERT_PATH;
  const controlKeyPath = DEFAULT_CONTROL_KEY_PATH;
  const steps = createRegressionSteps({ project, composeFile, rootCaPath, controlCertPath, controlKeyPath });
  const effectiveProject = project ?? DEFAULT_PROJECT;
  const effectiveComposeFile = composeFile ?? DEFAULT_COMPOSE_FILE;
  const effectiveRootCaPath = rootCaPath ?? DEFAULT_ROOT_CA_PATH;

  if (dryRun) {
    return {
      schema_version: 1,
      ok: true,
      classification: "STEP_CA_RENEWAL_REGRESSION_PLAN",
      project: effectiveProject,
      root_ca_path: sanitizeTempCredentialPath(effectiveRootCaPath),
      commands: steps.map((step) => ({
        id: step.id,
        command: safeDisplayCommand(step),
        timeout_ms: step.timeoutMs,
        env_keys: Object.keys({ ...DEFAULT_ENV, ...step.env }).sort(),
      })),
      contains_secret_material: false,
    };
  }

  const results = [];
  let cleanupResult = null;
  let rootCaRemoved = false;
  let controlCertRemoved = false;
  let controlKeyRemoved = false;
  try {
    for (const step of steps) {
      const result = executeStep(step, runner);
      results.push(result);
      if (
        ["copy_root_ca", "copy_control_client_cert", "copy_control_client_key"].includes(step.id) &&
        result.status === 0
      ) {
        const copiedPath = step.args.at(-1);
        if (existsSync(copiedPath)) {
          chmodSync(copiedPath, 0o600);
        }
      }
      if (result.status !== 0 && step.cleanup !== true) {
        if (step.id === "cp5_renewed_sds_runtime") {
          results.push(executeStep(createSdsLogsStep({
            project: effectiveProject,
            composeFile: effectiveComposeFile,
          }), runner));
        }
        break;
      }
    }
  } finally {
    cleanupResult = executeStep({
      id: "cleanup_after",
      command: "docker",
      args: [
        "compose",
        "-f",
        effectiveComposeFile,
        "-p",
        effectiveProject,
        "--profile",
        "pki",
        "--profile",
        "gateway",
        "down",
        "--remove-orphans",
        "-v",
      ],
      timeoutMs: 120000,
      cleanup: true,
    }, runner);
    if (existsSync(effectiveRootCaPath)) {
      rmSync(effectiveRootCaPath);
    }
    for (const path of [controlCertPath, controlKeyPath]) {
      if (existsSync(path)) {
        rmSync(path);
      }
    }
    rootCaRemoved = !existsSync(effectiveRootCaPath);
    controlCertRemoved = !existsSync(controlCertPath);
    controlKeyRemoved = !existsSync(controlKeyPath);
  }

  return analyzeRegressionResults({
    steps,
    results,
    cleanupResult,
    rootCaRemoved,
    controlCertRemoved,
    controlKeyRemoved,
  });
}

function createSdsLogsStep({ project, composeFile }) {
  assertSafeProject(project);
  return {
    id: "sds_logs_after_failure",
    command: "docker",
    args: [
      "compose",
      "-f",
      composeFile,
      "-p",
      project,
      "--profile",
      "gateway",
      "logs",
      "--no-color",
      "--tail",
      "120",
      "hexshield-sds",
    ],
    timeoutMs: 30000,
    cleanup: true,
  };
}

function executeStep(step, runner) {
  const startedAt = Date.now();
  const result = runner(step.command, step.args, {
    cwd: process.cwd(),
    env: {
      ...process.env,
      ...DEFAULT_ENV,
      ...step.env,
    },
    encoding: "utf8",
    timeout: step.timeoutMs,
    maxBuffer: 8 * 1024 * 1024,
  });
  return {
    id: step.id,
    command: safeDisplayCommand(step),
    status: result.status,
    signal: result.signal ?? null,
    duration_ms: Date.now() - startedAt,
    stdout: redactSensitive(result.stdout ?? ""),
    stderr: redactSensitive(result.stderr ?? ""),
    error: result.error ? redactObject(result.error) : undefined,
  };
}

function parseJsonOutput(stdout) {
  const text = String(stdout ?? "").trim();
  if (!text) {
    return null;
  }
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function safeCommandSummary(result) {
  return {
    id: result.id,
    command: result.command,
    status: result.status,
    signal: result.signal,
    duration_ms: result.duration_ms,
    stdout_excerpt: limit(result.stdout),
    stderr_excerpt: limit(result.stderr),
    error: result.error,
  };
}

function safeDisplayCommand(step) {
  return sanitizeTempCredentialPath(`${step.command} ${step.args.join(" ")}`);
}

function sanitizeTempCredentialPath(text) {
  return String(text).replace(
    /\S*hexshield-step-ca-renewal-root-ca-[^/\s]+\.crt/g,
    "$HEXSHIELD_STEP_CA_RENEWAL_ROOT_CA",
  ).replace(
    /\S*hexshield-step-ca-renewal-control-[^/\s]+\.crt/g,
    "$HEXSHIELD_STEP_CA_RENEWAL_CONTROL_CERT",
  ).replace(
    /\S*hexshield-step-ca-renewal-control-[^/\s]+\.key/g,
    "$HEXSHIELD_STEP_CA_RENEWAL_CONTROL_KEY",
  );
}

function assertSafeProject(project) {
  if (!/^hexshield-[a-z0-9][a-z0-9-]*$/.test(String(project))) {
    throw new Error(`refusing non-HexShield Docker Compose project: ${project}`);
  }
  return project;
}

function limit(text) {
  const value = String(text ?? "").trim();
  if (!value) {
    return "";
  }
  return value.length > 2000 ? `${value.slice(0, 2000)}...[truncated]` : value;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  const options = {
    dryRun: args.includes("--dry-run"),
  };
  const projectIndex = args.indexOf("--project");
  if (projectIndex !== -1) {
    options.project = args[projectIndex + 1];
  }
  const rootCaIndex = args.indexOf("--root-ca-path");
  if (rootCaIndex !== -1) {
    options.rootCaPath = args[rootCaIndex + 1];
  }

  const result = runRegression(options);
  process.stdout.write(`${JSON.stringify(redactObject(result), null, 2)}\n`);
  process.exitCode = result.ok ? 0 : 1;
}
