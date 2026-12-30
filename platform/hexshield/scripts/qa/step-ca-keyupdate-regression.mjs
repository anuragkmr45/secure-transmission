#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { redactSensitive } from "../../internal/logging/redaction.js";

export const TARGET_IMAGE = "hexshield/step-ca:0.30.2-go1.26.2-s17c";
export const GO_INSPECTOR_IMAGE =
  "golang:1.26.2-alpine@sha256:f85330846cde1e57ca9ec309382da3b8e6ae3ab943d2739500e08c86393a21b1";
export const PATCHED_GO_VERSION = "go1.26.2";
export const TEST_NAME = "TestMultipleKeyUpdate";

const args = new Set(process.argv.slice(2));

export function createKeyUpdateSteps({
  targetImage = TARGET_IMAGE,
  goInspectorImage = GO_INSPECTOR_IMAGE,
  workdirPlaceholder = "$HEXSHIELD_STEP_CA_KEYUPDATE_WORKDIR",
} = {}) {
  return [
    {
      id: "inspect_go_builder_image",
      command: "docker",
      args: ["image", "inspect", goInspectorImage, "--format", "{{.Id}}"],
      timeoutMs: 30000,
    },
    {
      id: "inspect_step_ca_image",
      command: "docker",
      args: ["image", "inspect", targetImage, "--format", "{{.Id}}"],
      timeoutMs: 30000,
    },
    {
      id: "go_crypto_tls_multiple_keyupdate",
      command: "docker",
      args: [
        "run",
        "--rm",
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--pids-limit",
        "128",
        "--memory",
        "768m",
        "--cpus",
        "1",
        "--env",
        "GOCACHE=/tmp/go-build",
        "--workdir",
        "/usr/local/go/src/crypto/tls",
        goInspectorImage,
        "/usr/local/go/bin/go",
        "test",
        ".",
        "-run",
        `^${TEST_NAME}$`,
        "-count=1",
        "-timeout",
        "20s",
        "-v",
      ],
      timeoutMs: 60000,
    },
    {
      id: "create_step_ca_inspection_container",
      command: "docker",
      args: ["create", "--name", "$HEXSHIELD_STEP_CA_KEYUPDATE_CONTAINER", targetImage],
      timeoutMs: 30000,
    },
    {
      id: "copy_step_ca_binary",
      command: "docker",
      args: [
        "cp",
        "$HEXSHIELD_STEP_CA_KEYUPDATE_CONTAINER:/usr/local/bin/step-ca",
        `${workdirPlaceholder}/step-ca`,
      ],
      timeoutMs: 30000,
    },
    {
      id: "copy_step_binary",
      command: "docker",
      args: [
        "cp",
        "$HEXSHIELD_STEP_CA_KEYUPDATE_CONTAINER:/usr/local/bin/step",
        `${workdirPlaceholder}/step`,
      ],
      timeoutMs: 30000,
    },
    {
      id: "inspect_step_ca_binary_metadata",
      command: "docker",
      args: createGoVersionCommand({ binary: "step-ca", goInspectorImage, workdirPlaceholder }),
      timeoutMs: 60000,
    },
    {
      id: "inspect_step_binary_metadata",
      command: "docker",
      args: createGoVersionCommand({ binary: "step", goInspectorImage, workdirPlaceholder }),
      timeoutMs: 60000,
    },
  ];
}

export function analyzeKeyUpdateResults({ results, cleanup = null }) {
  const byId = new Map(results.map((result) => [result.id, result]));
  const goTest = byId.get("go_crypto_tls_multiple_keyupdate");
  const stepCaMetadata = parseGoVersionMetadata(byId.get("inspect_step_ca_binary_metadata")?.stdout ?? "");
  const stepMetadata = parseGoVersionMetadata(byId.get("inspect_step_binary_metadata")?.stdout ?? "");
  const commandOk = [
    "inspect_go_builder_image",
    "inspect_step_ca_image",
    "go_crypto_tls_multiple_keyupdate",
    "create_step_ca_inspection_container",
    "copy_step_ca_binary",
    "copy_step_binary",
    "inspect_step_ca_binary_metadata",
    "inspect_step_binary_metadata",
  ].every((id) => byId.get(id)?.status === 0);
  const goTestOk = goTest?.status === 0 && goTest.stdout.includes(`--- PASS: ${TEST_NAME}`);
  const binaryMetadataOk = stepCaMetadata.go_version === PATCHED_GO_VERSION &&
    stepMetadata.go_version === PATCHED_GO_VERSION &&
    stepCaMetadata.module_path === "github.com/smallstep/certificates" &&
    stepMetadata.module_path === "github.com/smallstep/cli";
  const cleanupOk = cleanup?.inspection_container_removed === true && cleanup?.temporary_workspace_removed === true;
  const ok = commandOk && goTestOk && binaryMetadataOk && cleanupOk;

  return {
    schema_version: 1,
    ok,
    classification: ok ? "STEP_CA_KEYUPDATE_REGRESSION_PASSED" : "STEP_CA_KEYUPDATE_REGRESSION_FAILED",
    finding_id: "HS-SEC-0026",
    verification_level: ok ? "DEV_FULL" : "DEV_PARTIAL",
    qa_status: "QA_PENDING",
    advisory: {
      id: "GO-2026-4870",
      cve: "CVE-2026-32283",
      title: "Go crypto/tls TLS 1.3 multiple KeyUpdate denial of service",
    },
    target_image: TARGET_IMAGE,
    go_inspector_image: GO_INSPECTOR_IMAGE,
    runtime_scope:
      "bounded local Docker regression using the pinned Go builder's upstream crypto/tls test and final step-ca binary metadata; the Go test uses an ephemeral writable container layer, network none, and no CA listener is host-published",
    evidence: {
      go_builder_image_available: byId.get("inspect_go_builder_image")?.status === 0,
      step_ca_image_available: byId.get("inspect_step_ca_image")?.status === 0,
      upstream_multiple_keyupdate_test_passed: goTestOk,
      step_ca_binary_go_version: stepCaMetadata.go_version,
      step_binary_go_version: stepMetadata.go_version,
      step_ca_module_path: stepCaMetadata.module_path,
      step_module_path: stepMetadata.module_path,
      binary_metadata_patched: binaryMetadataOk,
      temporary_workspace_removed: cleanup?.temporary_workspace_removed === true,
      inspection_container_removed: cleanup?.inspection_container_removed === true,
    },
    commands: results.map(safeCommandSummary),
    closure_remaining: [
      "independent retest",
      "QA/UAT and production approval",
    ],
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    production_gate_eligible: false,
  };
}

export function parseGoVersionMetadata(text) {
  return {
    go_version: text.match(/^[^\n]+:\s+(go\d+\.\d+\.\d+)/m)?.[1] ?? null,
    module_path: text.match(/^\s*mod\s+([^\s]+)\s+([^\s]+)\s+/m)?.[1] ?? null,
    module_version: text.match(/^\s*mod\s+([^\s]+)\s+([^\s]+)\s+/m)?.[2] ?? null,
  };
}

function runKeyUpdateRegression({ dryRun = false, runner = spawnSync } = {}) {
  const workdir = mkdtempSync(join(tmpdir(), "hexshield-step-ca-keyupdate-"));
  const containerName = `hexshield-step-ca-keyupdate-${process.pid}`;
  const steps = createKeyUpdateSteps({ workdirPlaceholder: workdir });
  const cleanup = {
    temporary_workspace_removed: false,
    inspection_container_removed: false,
  };

  if (dryRun) {
    rmSync(workdir, { recursive: true, force: true });
    return {
      schema_version: 1,
      ok: true,
      classification: "STEP_CA_KEYUPDATE_REGRESSION_PLAN",
      commands: createKeyUpdateSteps().map((step) => ({
        id: step.id,
        command: safeDisplayCommand(step).replaceAll("$HEXSHIELD_STEP_CA_KEYUPDATE_CONTAINER", containerName),
        timeout_ms: step.timeoutMs,
      })),
      contains_secret_material: false,
    };
  }

  const results = [];
  try {
    for (const step of steps) {
      const materialized = materializeStep(step, { containerName });
      const result = executeStep(materialized, runner);
      results.push(result);
      if (result.status !== 0) {
        break;
      }
    }
  } finally {
    const removed = runner("docker", ["rm", "-f", containerName], { encoding: "utf8", timeout: 30000 });
    cleanup.inspection_container_removed = removed.status === 0 || String(removed.stderr ?? "").includes("No such container");
    rmSync(workdir, { recursive: true, force: true });
    cleanup.temporary_workspace_removed = true;
  }

  return analyzeKeyUpdateResults({ results, cleanup });
}

function createGoVersionCommand({ binary, goInspectorImage, workdirPlaceholder }) {
  return [
    "run",
    "--rm",
    "--network",
    "none",
    "--read-only",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
    "--pids-limit",
    "128",
    "--memory",
    "512m",
    "--cpus",
    "1",
    "--tmpfs",
    "/tmp:rw,nosuid,nodev,noexec,size=64m",
    "--mount",
    `type=bind,src=${workdirPlaceholder},dst=/scan,readonly`,
    goInspectorImage,
    "/usr/local/go/bin/go",
    "version",
    "-m",
    `/scan/${binary}`,
  ];
}

function materializeStep(step, { containerName }) {
  return {
    ...step,
    args: step.args.map((arg) => arg.replaceAll("$HEXSHIELD_STEP_CA_KEYUPDATE_CONTAINER", containerName)),
  };
}

function executeStep(step, runner) {
  const result = runner(step.command, step.args, {
    encoding: "utf8",
    timeout: step.timeoutMs,
    maxBuffer: 10 * 1024 * 1024,
  });
  return {
    id: step.id,
    command: safeDisplayCommand(step),
    status: result.status,
    signal: result.signal ?? null,
    stdout: redactSensitive(result.stdout ?? ""),
    stderr: redactSensitive(result.stderr ?? ""),
  };
}

function safeCommandSummary(result) {
  return {
    id: result.id,
    command: redactSensitive(result.command),
    status: result.status,
    signal: result.signal ?? null,
  };
}

function safeDisplayCommand(step) {
  return `${step.command} ${step.args.join(" ")}`
    .replace(
      /type=bind,src=(?:\/private)?\/var\/folders\/[^,\s]*hexshield-step-ca-keyupdate-[^,\s]+,dst=\/scan,readonly/g,
      "type=bind,src=$HEXSHIELD_STEP_CA_KEYUPDATE_WORKDIR,dst=/scan,readonly",
    )
    .replace(/\/private\/var\/folders\/\S*hexshield-step-ca-keyupdate-[^/\s]+/g, "$HEXSHIELD_STEP_CA_KEYUPDATE_WORKDIR")
    .replace(/\/var\/folders\/\S*hexshield-step-ca-keyupdate-[^/\s]+/g, "$HEXSHIELD_STEP_CA_KEYUPDATE_WORKDIR")
    .replace(/\/tmp\/hexshield-step-ca-keyupdate-[^/\s]+/g, "$HEXSHIELD_STEP_CA_KEYUPDATE_WORKDIR");
}

function emit(summary) {
  process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const summary = runKeyUpdateRegression({ dryRun: args.has("--dry-run") });
  emit(summary);
  process.exitCode = summary.ok ? 0 : 1;
}
