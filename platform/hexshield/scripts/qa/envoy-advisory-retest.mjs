#!/usr/bin/env node
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const dryRun = process.argv.includes("--dry-run");
const expectedImage =
  "envoyproxy/envoy:v1.38.3@sha256:5f7c43e1147412fdb3af578c651c67478a3df818eae89d2261e707e06c209cdb";
const expectedVersion = "1.38.3";
const advisory = {
  id: "GHSA-f8x4-rw5x-f3r7",
  cve: "CVE-2026-47778",
  patched_envoy_version: expectedVersion,
};

const checks = [
  {
    id: "static_advisory_gate",
    command: "npm",
    args: ["run", "qa:envoy-advisory"],
    purpose: "Verify the active Compose gateway image uses the patched immutable Envoy digest.",
  },
  {
    id: "static_gate_negative_tests",
    command: "node",
    args: ["--test", "test/envoy-advisory-gate.test.js"],
    purpose: "Verify the gate rejects affected and digestless Envoy references.",
  },
  {
    id: "local_image_present",
    command: "docker",
    args: ["image", "inspect", expectedImage, "--format", "{{.Id}}"],
    purpose: "Prove the retest uses an already-local image and does not require a pull.",
  },
  {
    id: "patched_binary_version",
    command: "docker",
    args: [
      "run",
      "--rm",
      "--network",
      "none",
      "--read-only",
      "--cap-drop",
      "ALL",
      "--security-opt",
      "no-new-privileges:true",
      "--memory",
      "256m",
      "--pids-limit",
      "128",
      "--entrypoint",
      "envoy",
      expectedImage,
      "--version",
    ],
    purpose: "Run the patched Envoy binary in an isolated container and verify it reports 1.38.3.",
  },
];

const results = [];

if (dryRun) {
  emit({
    ok: true,
    classification: "DRY_RUN",
    advisory,
    expected_image: expectedImage,
    checks: checks.map((check) => ({
      id: check.id,
      command: renderCommand(check),
      purpose: check.purpose,
      planned: true,
    })),
    runtime_embedded_nul_gate: {
      command: "HEXSHIELD_CP3_ROOT_CA=<public-root-ca> npm run cp3:envoy-embedded-nul-san-smoke",
      required_for_finding_closure: true,
      executed_by_this_gate: false,
    },
    independent_qa_claimed: false,
    contains_secret_material: false,
  });
  process.exit(0);
}

for (const check of checks) {
  results.push(await runCheck(check));
}

const versionResult = results.find((result) => result.id === "patched_binary_version");
const versionOk = versionResult?.stdout.includes(expectedVersion) === true;
if (versionResult) {
  versionResult.version_expected = expectedVersion;
  versionResult.version_observed = extractVersion(versionResult.stdout);
  versionResult.version_ok = versionOk;
  versionResult.ok = versionResult.ok && versionOk;
}

const ok = results.every((result) => result.ok === true);
emit({
  schema_version: 1,
  ok,
  classification: ok ? "ENVOY_ADVISORY_LOCAL_RETEST_PASSED_WITH_EXTERNAL_GATES" : "FAILED",
  advisory,
  expected_image: expectedImage,
  checks: results.map((result) => ({
    id: result.id,
    ok: result.ok,
    command: result.command,
    purpose: result.purpose,
    stdout_excerpt: safeExcerpt(result.stdout),
    stderr_excerpt: safeExcerpt(result.stderr),
    version_expected: result.version_expected,
    version_observed: result.version_observed,
    version_ok: result.version_ok,
  })),
  runtime_embedded_nul_gate: {
    command: "HEXSHIELD_CP3_ROOT_CA=<public-root-ca> npm run cp3:envoy-embedded-nul-san-smoke",
    existing_evidence: "HXV1-M2-012",
    required_for_finding_closure: true,
    executed_by_this_gate: false,
  },
  closure_remaining: [
    "independent_security_retest",
    "independent_qa",
    "uat",
    "production_approval",
  ],
  evidence_safety: {
    contains_secret_material: false,
    contains_live_hexdns_evidence: false,
    contains_black_box_qa: false,
    contains_human_qa_signoff: false,
    contains_human_uat_signoff: false,
    production_readiness_claimed: false,
    independent_qa_claimed: false,
  },
});
process.exitCode = ok ? 0 : 1;

async function runCheck(check) {
  try {
    const { stdout, stderr } = await execFileAsync(check.command, check.args, {
      timeout: 120000,
      maxBuffer: 4 * 1024 * 1024,
      env: process.env,
    });
    return {
      id: check.id,
      ok: true,
      command: renderCommand(check),
      purpose: check.purpose,
      stdout,
      stderr,
    };
  } catch (error) {
    return {
      id: check.id,
      ok: false,
      command: renderCommand(check),
      purpose: check.purpose,
      stdout: error.stdout ?? "",
      stderr: error.stderr ?? error.message,
    };
  }
}

function renderCommand(check) {
  return [check.command, ...check.args].join(" ");
}

function extractVersion(output) {
  return output.match(/\b1\.38\.3\b/)?.[0] ?? null;
}

function safeExcerpt(value) {
  const text = String(value ?? "").replaceAll(expectedImage, "envoyproxy/envoy:v1.38.3@sha256:<patched-digest>");
  return text.trim().slice(0, 1000);
}

function emit(value) {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}
