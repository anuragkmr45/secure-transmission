import { createHash } from "node:crypto";

const CLASSIFICATIONS = new Set(["PASSED", "FAILED", "BLOCKED", "SKIPPED"]);

export function percentile(values, fraction) {
  if (!Array.isArray(values) || values.length === 0) {
    return null;
  }
  const sorted = [...values].sort((left, right) => left - right);
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * fraction) - 1));
  return Number(sorted[index].toFixed(3));
}

export function summarizeBenchmark({
  name,
  classification,
  environment,
  workload,
  durationsMs = [],
  errors = 0,
  elapsedMs = 0,
  resources = {},
  thresholds = {},
  blocker = null,
  commit = process.env.HEXSHIELD_BENCHMARK_COMMIT ?? "WORKTREE",
} = {}) {
  if (!name || !CLASSIFICATIONS.has(classification)) {
    throw new Error("benchmark name and valid classification are required");
  }
  const requests = durationsMs.length;
  const throughput = elapsedMs > 0 ? requests / (elapsedMs / 1000) : 0;
  const result = {
    schema_version: 1,
    benchmark: name,
    classification,
    commit,
    measured_at: new Date().toISOString(),
    environment: safeObject(environment),
    workload: safeObject(workload),
    result: {
      requests,
      errors,
      error_rate: requests > 0 ? Number((errors / requests).toFixed(6)) : null,
      elapsed_ms: Number(Number(elapsedMs).toFixed(3)),
      requests_per_second: Number(throughput.toFixed(3)),
      p50_ms: percentile(durationsMs, 0.5),
      p95_ms: percentile(durationsMs, 0.95),
      p99_ms: percentile(durationsMs, 0.99),
      cpu_percent: finiteOrNull(resources.cpu_percent),
      memory_bytes: finiteOrNull(resources.memory_bytes),
      database_connections: finiteOrNull(resources.database_connections),
    },
    thresholds: safeObject(thresholds),
    blocker: blocker ? String(blocker) : null,
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    production_gate_eligible: false,
  };
  result.result_digest = createHash("sha256")
    .update(JSON.stringify({ ...result, measured_at: undefined, result_digest: undefined }))
    .digest("hex");
  return result;
}

function safeObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return {};
  }
  return Object.fromEntries(
    Object.entries(value)
      .filter(([key]) => !/token|secret|password|authorization|cookie|private.?key|dns01.?value/i.test(key))
      .map(([key, entry]) => [key, typeof entry === "string" ? redactUrlCredentials(entry) : entry]),
  );
}

function redactUrlCredentials(value) {
  try {
    const parsed = new URL(value);
    if (parsed.username || parsed.password) {
      parsed.username = "REDACTED";
      parsed.password = "REDACTED";
    }
    return parsed.toString();
  } catch {
    return value;
  }
}

function finiteOrNull(value) {
  const number = Number(value);
  return Number.isFinite(number) && number >= 0 ? number : null;
}
