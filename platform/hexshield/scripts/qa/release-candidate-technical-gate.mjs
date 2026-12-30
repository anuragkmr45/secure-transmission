#!/usr/bin/env node
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve, relative } from "node:path";

const repoRoot = resolve(new URL("../..", import.meta.url).pathname);
const npmCommand = process.platform === "win32" ? "npm.cmd" : "npm";
const startedAt = new Date().toISOString();
const evidencePath = process.env.HEXSHIELD_M4_RC_GATE_EVIDENCE_PATH ?? null;

const benchmarkEnv = {
  HEXSHIELD_BENCHMARK_APPLICATIONS: process.env.HEXSHIELD_BENCHMARK_APPLICATIONS ?? "1200",
  HEXSHIELD_BENCHMARK_OPERATIONS_EVENTS: process.env.HEXSHIELD_BENCHMARK_OPERATIONS_EVENTS ?? "12000",
  HEXSHIELD_BENCHMARK_WORKER_EVENTS: process.env.HEXSHIELD_BENCHMARK_WORKER_EVENTS ?? "12000",
  HEXSHIELD_BENCHMARK_WORKER_PENDING: process.env.HEXSHIELD_BENCHMARK_WORKER_PENDING ?? "250",
  HEXSHIELD_BENCHMARK_REQUESTS: process.env.HEXSHIELD_BENCHMARK_REQUESTS ?? "80",
  HEXSHIELD_BENCHMARK_CONCURRENCY: process.env.HEXSHIELD_BENCHMARK_CONCURRENCY ?? "8",
  HEXSHIELD_BENCHMARK_SOAK_APPLICATIONS: process.env.HEXSHIELD_BENCHMARK_SOAK_APPLICATIONS ?? "250",
  HEXSHIELD_BENCHMARK_SOAK_SECONDS: process.env.HEXSHIELD_BENCHMARK_SOAK_SECONDS ?? "20",
  HEXSHIELD_BENCHMARK_SOAK_INTERVAL_MS: process.env.HEXSHIELD_BENCHMARK_SOAK_INTERVAL_MS ?? "100",
};

const gates = [
  {
    id: "release_readiness",
    kind: "required",
    command: npmCommand,
    args: ["run", "qa:m4:release-readiness"],
    expect: (json) => json?.ok === true &&
      json?.release_candidate_created === false &&
      json?.production_ready_claimed === false &&
      json?.qa_full_claimed === false,
  },
  {
    id: "supply_chain",
    kind: "required",
    command: npmCommand,
    args: ["run", "qa:supply-chain"],
    expect: (json) => json?.classification === "PASSED" && json?.production_gate_eligible === false,
  },
  {
    id: "local_api_benchmark",
    kind: "required",
    command: npmCommand,
    args: ["run", "benchmark:api"],
    env: benchmarkEnv,
    expect: benchmarkPassed,
  },
  {
    id: "local_dashboard_benchmark",
    kind: "required",
    command: npmCommand,
    args: ["run", "benchmark:dashboard"],
    env: benchmarkEnv,
    expect: benchmarkPassed,
  },
  {
    id: "local_worker_benchmark",
    kind: "required",
    command: npmCommand,
    args: ["run", "benchmark:worker"],
    env: benchmarkEnv,
    expect: benchmarkPassed,
  },
  {
    id: "local_short_soak",
    kind: "required_measurement_before_rc",
    blocking: false,
    command: npmCommand,
    args: ["run", "benchmark:soak"],
    env: benchmarkEnv,
    expect: benchmarkPassed,
  },
  {
    id: "release_regression",
    kind: "required",
    command: npmCommand,
    args: ["run", "cp6:release-regression-smoke"],
    timeoutMs: Number(process.env.HEXSHIELD_M4_RELEASE_REGRESSION_TIMEOUT_MS ?? 300000),
    expect: (json) => json?.ok === true &&
      json?.production_ready_claimed === false &&
      json?.qa_full_claimed === false &&
      json?.contains_live_hexdns_evidence === false,
  },
];

const externalGates = [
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
    id: "production_release_signing",
    status: "BLOCKED_EXTERNAL",
    reason: "No production signing/provenance authority approval or release-owner signed checksum evidence is present.",
  },
  {
    id: "production_custody",
    status: "BLOCKED_EXTERNAL",
    reason: "No production hardware or approved external custody provider execution evidence is present.",
  },
  {
    id: "human_approvals",
    status: "PENDING_HUMAN_APPROVAL",
    reason: "Security, QA, UAT, operations, custody, release, and Product/SRE approvals remain pending.",
  },
];

const results = [];
for (const gate of gates) {
  results.push(runGate(gate));
  if (results.at(-1).status !== "PASSED" && gate.blocking !== false) {
    break;
  }
}

const blockingResults = results.filter((result) => result.blocking !== false);
const nonBlockingFailures = results.filter((result) => result.blocking === false && result.status !== "PASSED");
const worktreeClean = (git(["status", "--porcelain"]) ?? "").trim() === "";
const passed = results.length === gates.length &&
  blockingResults.every((result) => result.status === "PASSED") &&
  worktreeClean === true;
const allBenchmarksPassed = results
  .filter((result) => result.id.startsWith("local_") && result.id.endsWith("_benchmark"))
  .every((result) => result.status === "PASSED");
const commit = git(["rev-parse", "HEAD"]) ?? "UNKNOWN";
const failureClassification = worktreeClean === false
  ? "M4_LOCAL_RC_TECHNICAL_GATE_FAILED_DIRTY_WORKTREE"
  : "M4_LOCAL_RC_TECHNICAL_GATE_FAILED";
const result = {
  schema_version: 1,
  artifact_type: "hexshield_v1_local_release_candidate_technical_gate",
  ok: passed,
  classification: passed
    ? nonBlockingFailures.length === 0
      ? "M4_LOCAL_RC_TECHNICAL_GATE_PASSED_WITH_EXTERNAL_GATES"
      : "M4_LOCAL_RC_CORE_TECHNICAL_GATE_PASSED_WITH_RETEST_REQUIRED"
    : failureClassification,
  started_at: startedAt,
  completed_at: new Date().toISOString(),
  commit,
  branch: git(["branch", "--show-current"]) ?? "UNKNOWN",
  tested_worktree_clean: worktreeClean,
  qa_status: "QA_PENDING",
  release_candidate_creation_allowed: false,
  release_candidate_created: false,
  release_candidate_claimed: false,
  production_approved: false,
  production_ready_claimed: false,
  qa_full_claimed: false,
  contains_release_regression_evidence: true,
  contains_current_commit_benchmark_evidence: allBenchmarksPassed,
  contains_bounded_soak_pass: results.find((result) => result.id === "local_short_soak")?.status === "PASSED",
  contains_production_topology_evidence: false,
  contains_live_hexdns_evidence: false,
  contains_human_qa_signoff: false,
  contains_human_uat_signoff: false,
  contains_production_hardware_custody_evidence: false,
  production_gate_eligible: false,
  benchmark_profile: {
    type: "local_disposable_postgresql_current_commit",
    production_topology: false,
    settings: benchmarkEnv,
  },
  source_tree_state: {
    clean_required_for_rc_technical_evidence: true,
    working_tree_clean: worktreeClean,
    benchmark_evidence_bound_to_commit: worktreeClean === true,
  },
  gates: results,
  retest_required: [
    ...nonBlockingFailures.map((failure) => ({
      id: failure.id,
      reason: "Short local soak measurement did not satisfy the existing bounded-resource threshold; run the documented full-duration soak before creating a release candidate.",
    })),
  ],
  external_gates: externalGates,
  limitations: [
    "This is local release-candidate technical evidence, not a created release candidate.",
    "Local release-candidate technical evidence is valid only when generated from a clean committed source tree.",
    "The benchmark profile uses disposable local PostgreSQL and reduced workloads by default; it is not production-topology load evidence or Product/SRE approval.",
    "Release-candidate creation remains disallowed until full-duration soak, production-topology performance, supply-chain provenance, live HexDNS, custody, and human approval gates are complete.",
    "External and human gates are reported separately and are not converted into passed gates.",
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

function runGate(gate) {
  const started = Date.now();
  const rendered = [gate.command, ...gate.args].join(" ");
  const child = spawnSync(gate.command, gate.args, {
    cwd: repoRoot,
    encoding: "utf8",
    env: { ...process.env, ...(gate.env ?? {}) },
    timeout: gate.timeoutMs ?? 180000,
    maxBuffer: 30 * 1024 * 1024,
  });
  const output = `${child.stdout ?? ""}\n${child.stderr ?? ""}`;
  const json = parseFirstJson(output);
  const status = child.error
    ? "FAILED"
    : child.status === 0 && gate.expect(json) ? "PASSED" : "FAILED";
  return {
    id: gate.id,
    kind: gate.kind,
    blocking: gate.blocking !== false,
    status,
    command: rendered,
    duration_ms: Date.now() - started,
    exit_code: child.status,
    summary: summarizeJson(json),
    output_tail: safeTail(output),
    error: child.error ? redact(child.error.message) : null,
  };
}

function benchmarkPassed(json) {
  return json?.classification === "PASSED" &&
    json?.production_gate_eligible === false &&
    json?.contains_live_hexdns_evidence === false &&
    Array.isArray(json?.results) &&
    json.results.every((result) => result.threshold_result === "PASS");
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
  return {
    ok: json.ok ?? null,
    classification: json.classification ?? null,
    benchmark: json.benchmark ?? null,
    qa_status: json.qa_status ?? null,
    release_candidate_created: json.release_candidate_created ?? null,
    production_ready_claimed: json.production_ready_claimed ?? null,
    production_gate_eligible: json.production_gate_eligible ?? null,
    result_digest: json.result_digest ?? null,
  };
}

function writeEvidence(path, value) {
  const resolved = resolve(repoRoot, path);
  const relativePath = relative(repoRoot, resolved);
  if (relativePath.startsWith("..") || relativePath.includes("..") || !relativePath.startsWith("evidence/execution/")) {
    throw new Error("M4 RC gate evidence path must stay under evidence/execution/");
  }
  mkdirSync(dirname(resolved), { recursive: true });
  writeFileSync(resolved, `${JSON.stringify(value, null, 2)}\n`);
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
  const marker = (part) => ["-----", part, "-----"].join("");
  const keyBlockPattern = new RegExp(`${marker("BEGIN [^-]*PRIVATE KEY")}[\\s\\S]*?${marker("END [^-]*PRIVATE KEY")}`, "gi");
  return String(value ?? "")
    .replaceAll(keyBlockPattern, "[REDACTED PRIVATE KEY BLOCK]")
    .replaceAll(/(authorization|bearer|token|secret|password|private[_ -]?key|dns01[_ -]?value|client[_ -]?secret)[=: ]+[^\s,}]+/gi, "$1=REDACTED")
    .replaceAll(/postgres(?:ql)?:\/\/[^\s]+/gi, "postgres://REDACTED");
}
