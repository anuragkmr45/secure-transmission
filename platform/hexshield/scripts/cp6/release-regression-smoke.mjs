#!/usr/bin/env node
import { execFile } from "node:child_process";
import { readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { redactObject, redactSensitive } from "../../internal/logging/redaction.js";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const commandTimeoutMs = Number(process.env.HEXSHIELD_CP6_RELEASE_GATE_TIMEOUT_MS ?? 180000);

const gates = [
  { id: "unit_regression", command: "npm", args: ["test"] },
  { id: "build_lint", command: "npm", args: ["run", "build"] },
  { id: "format", command: "npm", args: ["run", "fmt"] },
  { id: "secret_scan", command: "npm", args: ["run", "secret-scan"] },
  { id: "tracker_validate", command: "npm", args: ["run", "tracker:validate"] },
  { id: "ga_readiness", command: "npm", args: ["run", "ga-readiness"] },
  { id: "release_integrity", command: "npm", args: ["run", "cp6:release-integrity-smoke"] },
  { id: "failure_regression", command: "npm", args: ["run", "cp6:failure-regression-smoke"] },
  { id: "diff_check", command: "git", args: ["diff", "--check"] },
  { id: "cleanup_dry_run", command: "npm", args: ["run", "dev:clean", "--", "--dry-run", "--project", "hexshield-cp6"] },
];

const externalGates = [
  {
    id: "live_hexdns",
    status: "BLOCKED_EXTERNAL",
    reason: "Live HexDNS endpoint, scoped token-file credentials, trust material, authoritative evidence, and approval inputs are not available.",
  },
  {
    id: "production_release_signing",
    status: "BLOCKED_EXTERNAL",
    reason: "Production release signing/provenance authority approval is not present.",
  },
  {
    id: "human_qa_uat",
    status: "QA_SIGNOFF_PENDING",
    reason: "Independent QA/UAT signoff has not been supplied.",
  },
];

try {
  const results = [];
  for (const gate of gates) {
    results.push(await runGate(gate));
  }
  results.push(await retiredNameScan());
  results.push(tempCleanupGate());

  const ok = results.every((result) => result.status === "PASSED");
  console.log(JSON.stringify(redactObject({
    ok,
    classification: ok ? "IMPLEMENTED_AND_RUNTIME_VERIFIED" : "IMPLEMENTED_NOT_RUNTIME_VERIFIED",
    verified_by_role: "Codex Goal Mode developer verification",
    qa_status: "QA_PENDING",
    qa_full_claimed: false,
    contains_release_regression_evidence: true,
    contains_automated_qa_evidence: true,
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    production_ready_claimed: false,
    gates: results,
    external_gates: externalGates,
    limitations: [
      "This is local automated release-regression evidence, not independent QA, UAT, live HexDNS evidence, production signing approval, or production readiness.",
      "Skipped or blocked external gates are reported separately and are not converted into passed gates.",
    ],
  }), null, 2));
  process.exitCode = ok ? 0 : 1;
} catch (error) {
  console.log(JSON.stringify(redactObject({
    ok: false,
    classification: "IMPLEMENTED_NOT_RUNTIME_VERIFIED",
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
      env: process.env,
      timeout: commandTimeoutMs,
      maxBuffer: 20 * 1024 * 1024,
    });
    return {
      id: gate.id,
      status: "PASSED",
      command: renderCommand(gate.command, gate.args),
      duration_ms: Date.now() - started,
      stdout_excerpt: summarizeSuccess(stdout),
      stderr_excerpt: summarizeSuccess(stderr),
    };
  } catch (error) {
    return {
      id: gate.id,
      status: "FAILED",
      command: renderCommand(gate.command, gate.args),
      duration_ms: Date.now() - started,
      error: {
        code: error.code ?? null,
        message: redactSensitive(error.message),
        stdout_excerpt: limitText(redactSensitive(error.stdout ?? "")),
        stderr_excerpt: limitText(redactSensitive(error.stderr ?? "")),
      },
    };
  }
}

async function retiredNameScan() {
  const commandLabel = "rg retired DNS product name pattern -S .";
  const args = [
    "-n",
    "--hidden",
    "--glob",
    "!.git/**",
    "--glob",
    "!node_modules/**",
    "--glob",
    "!coverage/**",
    "--glob",
    "!tmp/**",
    "--glob",
    "!dist/**",
    "--glob",
    "!build/**",
    retiredDnsProductPattern(),
    "-S",
    ".",
  ];
  const result = await runGate({ id: "retired_dns_product_name_scan", command: "rg", args });
  if (result.status === "FAILED" && result.error?.code === 1) {
    return {
      id: "retired_dns_product_name_scan",
      status: "PASSED",
      command: commandLabel,
      duration_ms: result.duration_ms,
      stdout_excerpt: "retired DNS product name scan passed",
      stderr_excerpt: "",
    };
  }
  if (result.status === "PASSED") {
    return {
      id: "retired_dns_product_name_scan",
      status: "FAILED",
      command: commandLabel,
      duration_ms: result.duration_ms,
      stdout_excerpt: "retired DNS product name match found",
      stderr_excerpt: "",
      error: { message: "retired DNS product name appeared in active material" },
    };
  }
  return { ...result, command: commandLabel };
}

function tempCleanupGate() {
  const leftovers = readdirSync(tmpdir()).filter((entry) => entry.startsWith("hexshield-cp6-release-"));
  return {
    id: "temp_release_cleanup",
    status: leftovers.length === 0 ? "PASSED" : "FAILED",
    command: "readdir tempdir hexshield-cp6-release-*",
    leftover_count: leftovers.length,
  };
}

function retiredDnsProductPattern() {
  const joined = (left, right) => `${left}${right}`;
  const spaced = (left, right) => `${left} ${right}`;
  return [
    joined("Aegis", "DNS"),
    joined("aegis", "dns"),
    joined("AEGIS", "DNS"),
    spaced("Aegis", "DNS"),
    spaced("aegis", "dns"),
  ].join("|");
}

function renderCommand(command, args) {
  return [command, ...args].join(" ");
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
