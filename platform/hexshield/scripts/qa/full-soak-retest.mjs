#!/usr/bin/env node
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";

import { resolveRepoInputPath } from "./repo-paths.mjs";

const repoRoot = resolve(new URL("../..", import.meta.url).pathname);
const npmCommand = process.platform === "win32" ? "npm.cmd" : "npm";
const evidencePath = process.env.HEXSHIELD_M4_SOAK_EVIDENCE_PATH ?? null;
const performanceApprovalPath = process.env.HEXSHIELD_M4_PERFORMANCE_APPROVAL_PATH ??
  "evidence/approvals/performance-target-approval.json";
const startedAt = new Date().toISOString();
const fullDurationSeconds = Number(process.env.HEXSHIELD_BENCHMARK_SOAK_SECONDS ?? 1800);
const allowShort = process.env.HEXSHIELD_M4_SOAK_ALLOW_SHORT === "true";
const performanceApproval = readRepoJson(performanceApprovalPath);
const performanceApprovalIssues = validatePendingPerformanceApproval(performanceApproval);
const performanceApprovalResult = {
  path: performanceApprovalPath,
  ok: performanceApprovalIssues.length === 0,
  status: performanceApproval.status,
  approved: performanceApproval.approved,
  production_ready_claimed: performanceApproval.production_ready_claimed,
  issues: performanceApprovalIssues,
};

const preflightIssues = [];
if (!Number.isInteger(fullDurationSeconds) || fullDurationSeconds < 1) {
  preflightIssues.push("HEXSHIELD_BENCHMARK_SOAK_SECONDS must be a positive integer");
}
if (fullDurationSeconds < 1800 && !allowShort) {
  preflightIssues.push("full-duration M4 soak retest requires at least 1800 seconds unless HEXSHIELD_M4_SOAK_ALLOW_SHORT=true is set for diagnostics");
}
if (!performanceApprovalResult.ok) {
  preflightIssues.push("performance target approval artifact must remain pending until authorized Product/SRE approval exists");
}

let gate;
if (preflightIssues.length === 0) {
  gate = runSoak();
} else {
  gate = {
    id: "full_duration_bounded_soak",
    status: "FAILED",
    command: "npm run benchmark:soak",
    exit_code: null,
    duration_ms: 0,
    summary: null,
    output_tail: "",
    error: preflightIssues.join("; "),
  };
}

const passed = gate.status === "PASSED";
const result = {
  schema_version: 1,
  artifact_type: "hexshield_v1_m4_full_duration_soak_retest",
  ok: passed,
  classification: passed
    ? "M4_FULL_DURATION_SOAK_PASSED"
    : "M4_FULL_DURATION_SOAK_FAILED",
  started_at: startedAt,
  completed_at: new Date().toISOString(),
  commit: git(["rev-parse", "HEAD"]) ?? "UNKNOWN",
  branch: git(["branch", "--show-current"]) ?? "UNKNOWN",
  tested_worktree_clean: (git(["status", "--porcelain"]) ?? "").trim() === "",
  qa_status: "QA_PENDING",
  release_candidate_creation_allowed: false,
  release_candidate_created: false,
  release_candidate_claimed: false,
  production_approved: false,
  production_ready_claimed: false,
  qa_full_claimed: false,
  contains_full_duration_soak_evidence: passed,
  contains_production_topology_evidence: false,
  contains_live_hexdns_evidence: false,
  contains_human_qa_signoff: false,
  contains_human_uat_signoff: false,
  contains_production_hardware_custody_evidence: false,
  production_gate_eligible: false,
  performance_target_approval: performanceApprovalResult,
  gate,
  external_gates: [
    {
      id: "production_topology_load",
      status: "BLOCKED_EXTERNAL",
      reason: "No approved production-like topology, load shape, database-pool saturation target, or Product/SRE approval artifact is present.",
    },
    {
      id: "live_hexdns",
      status: "BLOCKED_EXTERNAL",
      reason: "No approved live HexDNS endpoint, scoped credentials, trust material, safe domain, gateway target, or Agent-publication evidence is present.",
    },
    {
      id: "human_approvals",
      status: "PENDING_HUMAN_APPROVAL",
      reason: "Security, QA, UAT, operations, custody, release, and Product/SRE approvals remain pending.",
    },
  ],
  limitations: [
    "This is a local full-duration bounded soak retest, not production-topology performance evidence.",
    "Release-candidate creation remains disallowed until production-topology performance, supply-chain provenance, live HexDNS, custody, signing, and human approval gates are complete.",
  ],
};
result.result_digest = createHash("sha256")
  .update(JSON.stringify({ ...result, result_digest: undefined }))
  .digest("hex");

if (evidencePath) {
  writeEvidence(evidencePath, result);
}

console.log(JSON.stringify(result, null, 2));
process.exitCode = passed ? 0 : 1;

function runSoak() {
  const started = Date.now();
  const child = spawnSync(npmCommand, ["run", "benchmark:soak"], {
    cwd: repoRoot,
    encoding: "utf8",
    env: process.env,
    timeout: Number(process.env.HEXSHIELD_M4_SOAK_TIMEOUT_MS ?? 2100000),
    maxBuffer: 30 * 1024 * 1024,
  });
  const output = `${child.stdout ?? ""}\n${child.stderr ?? ""}`;
  const json = parseFirstJson(output);
  const status = child.error
    ? "FAILED"
    : child.status === 0 &&
      json?.classification === "PASSED" &&
      json?.production_gate_eligible === false &&
      json?.contains_live_hexdns_evidence === false
      ? "PASSED"
      : "FAILED";
  return {
    id: "full_duration_bounded_soak",
    status,
    command: "npm run benchmark:soak",
    exit_code: child.status,
    duration_ms: Date.now() - started,
    summary: summarizeJson(json),
    output_tail: safeTail(output),
    error: child.error ? redact(child.error.message) : null,
  };
}

function parseFirstJson(text) {
  const source = String(text ?? "");
  const start = source.indexOf("{");
  if (start === -1) {
    return null;
  }
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let index = start; index < source.length; index += 1) {
    const char = source[index];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (char === "\\") {
        escaped = true;
      } else if (char === "\"") {
        inString = false;
      }
      continue;
    }
    if (char === "\"") {
      inString = true;
    } else if (char === "{") {
      depth += 1;
    } else if (char === "}") {
      depth -= 1;
      if (depth === 0) {
        try {
          return JSON.parse(source.slice(start, index + 1));
        } catch {
          return null;
        }
      }
    }
  }
  return null;
}

function summarizeJson(json) {
  if (!json || typeof json !== "object") {
    return null;
  }
  const result = Array.isArray(json.results) ? json.results[0] : null;
  return {
    classification: json.classification ?? null,
    benchmark: json.benchmark ?? null,
    duration_seconds: json.workload?.duration_seconds ?? null,
    requests: result?.requests ?? null,
    errors: result?.errors ?? null,
    p95_ms: result?.p95_ms ?? null,
    rss_growth_percent: result?.rss_growth_percent ?? null,
    file_descriptor_growth_percent: result?.file_descriptor_growth_percent ?? null,
    database_connection_growth_percent: result?.database_connection_growth_percent ?? null,
    pending_queue_growth_percent: result?.pending_queue_growth_percent ?? null,
    threshold_result: result?.threshold_result ?? null,
    production_gate_eligible: json.production_gate_eligible ?? null,
  };
}

function writeEvidence(path, value) {
  const resolved = resolve(repoRoot, path);
  const relativePath = relative(repoRoot, resolved);
  if (relativePath.startsWith("..") || relativePath.includes("..") || !relativePath.startsWith("evidence/execution/")) {
    throw new Error("M4 soak evidence path must stay under evidence/execution/");
  }
  mkdirSync(dirname(resolved), { recursive: true });
  writeFileSync(resolved, `${JSON.stringify(value, null, 2)}\n`);
}

function readRepoJson(path) {
  const resolved = resolveRepoInputPath(path, "M4 soak input path");
  return JSON.parse(readFileSync(resolved, "utf8"));
}

function validatePendingPerformanceApproval(approval) {
  const issues = [];
  if (approval.status !== "PENDING_HUMAN_APPROVAL") {
    issues.push("status must remain PENDING_HUMAN_APPROVAL");
  }
  if (approval.approved === true) {
    issues.push("approved must remain false");
  }
  if (String(approval.approval_decision ?? "").trim().toUpperCase() === "APPROVED") {
    issues.push("approval_decision must remain pending");
  }
  if (approval.production_ready_claimed === true) {
    issues.push("production readiness must not be claimed");
  }
  if (hasUsablePendingText(approval.release_commit) || hasUsablePendingText(approval.evidence_bundle_hash)) {
    issues.push("release and evidence binding must remain pending");
  }
  if (Array.isArray(approval.image_digests) && approval.image_digests.length > 0) {
    issues.push("image_digests must remain empty until Product/SRE approval");
  }
  if (hasUsablePendingText(approval.approver_name)) {
    issues.push("approver_name must remain pending");
  }
  if (hasUsablePendingText(approval.approval_date) || hasUsablePendingText(approval.expiry_or_review_date)) {
    issues.push("approval dates must remain pending");
  }
  if (hasUsablePendingText(approval.signature_or_approval_reference)) {
    issues.push("signature_or_approval_reference must remain pending");
  }
  for (const sensitiveKey of [
    "contains_private_key",
    "contains_hsm_pin",
    "contains_token",
    "contains_authorization_header",
    "contains_session_cookie",
    "contains_raw_dns01_value",
  ]) {
    if (approval[sensitiveKey] === true) {
      issues.push(`${sensitiveKey} must be false`);
    }
  }
  return issues;
}

function hasUsablePendingText(value) {
  const text = String(value ?? "").trim();
  return text.length > 0
    && !/^PENDING(?:_|$)/i.test(text)
    && !/^PENDING_RELEASE_CANDIDATE$/i.test(text)
    && !/^(?:TBD|TODO|PLACEHOLDER)$/i.test(text);
}

function git(args) {
  try {
    return execFileSync("git", args, {
      cwd: repoRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return null;
  }
}

function safeTail(output) {
  return redact(output)
    .split(/\r?\n/)
    .filter(Boolean)
    .slice(-18)
    .join("\n")
    .slice(-3000);
}

function redact(value) {
  return String(value ?? "")
    .replaceAll(/(authorization|bearer|token|secret|password|private[_ -]?key|dns01[_ -]?value|client[_ -]?secret)[=: ]+[^\s,}]+/gi, "$1=REDACTED")
    .replaceAll(/postgres(?:ql)?:\/\/[^\s]+/gi, "postgres://REDACTED");
}
