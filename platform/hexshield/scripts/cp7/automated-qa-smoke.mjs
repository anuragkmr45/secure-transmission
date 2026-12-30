#!/usr/bin/env node
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { redactObject, redactSensitive } from "../../internal/logging/redaction.js";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const commandTimeoutMs = Number(process.env.HEXSHIELD_CP7_QA_GATE_TIMEOUT_MS ?? 240000);

const gates = [
  {
    id: "dashboard_accessibility_fixture",
    command: "npm",
    args: ["run", "cp3:dashboard-accessibility-smoke"],
    env: { HEXSHIELD_DASHBOARD_FIXTURE: "true" },
    coverage: ["dashboard semantics", "status text", "manual DNS disclosure", "focus style", "responsive CSS"],
  },
  {
    id: "dashboard_workflow_fixture",
    command: "npm",
    args: ["run", "cp3:dashboard-workflow-smoke"],
    env: { HEXSHIELD_DASHBOARD_FIXTURE: "true" },
    coverage: [
      "onboarding steps",
      "manual DNS instructions",
      "DNS/certificate/gateway/backend/policy failure states",
      "session expiry and device revocation labels",
      "recovery labels",
    ],
  },
  {
    id: "identity_auth_policy_api",
    command: "npm",
    args: ["run", "cp4:auth-smoke"],
    coverage: ["BFF session", "secure cookie", "CSRF", "OIDC callback fixture", "session revocation"],
  },
  {
    id: "runtime_policy_api",
    command: "npm",
    args: ["run", "cp4:runtime-policy-smoke"],
    coverage: ["role denial", "MFA denial", "device denial", "policy-required startup fail-closed"],
  },
  {
    id: "identity_dashboard_api",
    command: "npm",
    args: ["run", "cp4:identity-dashboard-smoke"],
    coverage: ["identity summary API", "access-policy dashboard panel", "users/devices dashboard panel"],
  },
  {
    id: "failure_regression",
    command: "npm",
    args: ["run", "cp6:failure-regression-smoke"],
    coverage: ["DNS failure", "gateway identity failure", "policy failure", "lifecycle failure", "release tamper failure"],
  },
  {
    id: "release_regression",
    command: "npm",
    args: ["run", "cp6:release-regression-smoke"],
    coverage: ["unit regression", "build", "format", "secret scan", "tracker validation", "release integrity"],
  },
];

try {
  const results = [];
  for (const gate of gates) {
    results.push(await runGate(gate));
  }
  const ok = results.every((result) => result.status === "PASSED");
  console.log(JSON.stringify(redactObject({
    ok,
    classification: ok ? "IMPLEMENTED_AND_DEV_VERIFIED" : "IMPLEMENTED_NOT_DEV_VERIFIED",
    verified_by_role: "Codex Goal Mode developer verification",
    qa_status: "QA_PENDING",
    qa_full_claimed: false,
    contains_automated_qa_evidence: true,
    contains_dashboard_workflow_evidence: true,
    contains_accessibility_evidence: true,
    contains_failure_regression_evidence: true,
    contains_release_regression_evidence: true,
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    production_ready_claimed: false,
    gates: results,
    human_gates: [
      {
        id: "independent_qa",
        status: "QA_SIGNOFF_PENDING",
        reason: "Independent QA signoff has not been supplied.",
      },
      {
        id: "uat",
        status: "QA_SIGNOFF_PENDING",
        reason: "UAT signoff has not been supplied.",
      },
    ],
    external_gates: [
      {
        id: "live_hexdns",
        status: "BLOCKED_EXTERNAL",
        reason: "Live HexDNS endpoint, scoped token-file credentials, trust material, authoritative evidence, and approval inputs are not available.",
      },
    ],
    limitations: [
      "This is local automated QA handoff evidence, not independent QA signoff, UAT, live HexDNS evidence, or production readiness.",
      "Fixture dashboard checks are marked as fixture evidence and are not promoted to live external evidence.",
      "Skipped or blocked external and human gates are reported separately and are not converted into passed gates.",
    ],
  }), null, 2));
  process.exitCode = ok ? 0 : 1;
} catch (error) {
  console.log(JSON.stringify(redactObject({
    ok: false,
    classification: "IMPLEMENTED_NOT_DEV_VERIFIED",
    qa_status: "QA_PENDING",
    qa_full_claimed: false,
    error: {
      name: error.name,
      message: redactSensitive(error.message),
      stdout: limitText(redactSensitive(error.stdout ?? "")),
      stderr: limitText(redactSensitive(error.stderr ?? "")),
    },
  }), null, 2));
  process.exitCode = 1;
}

async function runGate(gate) {
  const started = Date.now();
  try {
    const { stdout, stderr } = await execFileAsync(gate.command, gate.args, {
      cwd: repoRoot,
      env: { ...process.env, ...(gate.env ?? {}) },
      timeout: commandTimeoutMs,
      maxBuffer: 30 * 1024 * 1024,
    });
    return {
      id: gate.id,
      status: "PASSED",
      command: renderCommand(gate),
      duration_ms: Date.now() - started,
      coverage: gate.coverage,
      stdout_excerpt: summarizeSuccess(stdout),
      stderr_excerpt: summarizeSuccess(stderr),
    };
  } catch (error) {
    return {
      id: gate.id,
      status: "FAILED",
      command: renderCommand(gate),
      duration_ms: Date.now() - started,
      coverage: gate.coverage,
      error: {
        code: error.code ?? null,
        message: redactSensitive(error.message),
        stdout_excerpt: limitText(redactSensitive(error.stdout ?? "")),
        stderr_excerpt: limitText(redactSensitive(error.stderr ?? "")),
      },
    };
  }
}

function renderCommand(gate) {
  const envPrefix = Object.entries(gate.env ?? {}).map(([key, value]) => `${key}=${value}`);
  return [...envPrefix, gate.command, ...gate.args].join(" ");
}

function summarizeSuccess(text) {
  const safe = redactSensitive(text ?? "").trim();
  if (!safe) {
    return "";
  }
  const lines = safe.split(/\r?\n/).filter(Boolean);
  return limitText(lines.slice(-8).join("\n"));
}

function limitText(text) {
  return text.length > 2000 ? `${text.slice(0, 2000)}...` : text;
}
