#!/usr/bin/env node
import { performance } from "node:perf_hooks";
import { summarizeBenchmark } from "../../internal/observability/benchmark-result.js";

const benchmark = process.argv[2] ?? "api";
const target = targetFor(benchmark);
const requests = positiveInteger(process.env.HEXSHIELD_BENCHMARK_REQUESTS, benchmark === "soak" ? 1800 : 200);
const concurrency = positiveInteger(process.env.HEXSHIELD_BENCHMARK_CONCURRENCY, benchmark === "soak" ? 1 : 10);
const timeoutMs = positiveInteger(process.env.HEXSHIELD_BENCHMARK_TIMEOUT_MS, 5000);
const intervalMs = benchmark === "soak"
  ? positiveInteger(process.env.HEXSHIELD_BENCHMARK_SOAK_INTERVAL_MS, 1000)
  : 0;

if (!target) {
  output(summarizeBenchmark({
    name: benchmark,
    classification: "BLOCKED",
    blocker: `Set the documented target environment variable for ${benchmark}`,
    environment: { runtime: process.version },
    workload: { requests, concurrency },
  }));
  process.exitCode = 2;
} else {
  const durations = [];
  let errors = 0;
  let next = 0;
  const started = performance.now();
  await Promise.all(Array.from({ length: concurrency }, async () => {
    while (true) {
      const index = next;
      next += 1;
      if (index >= requests) {
        break;
      }
      const requestStarted = performance.now();
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const response = await fetch(target, {
          signal: controller.signal,
          headers: { accept: benchmark === "dashboard" ? "text/html" : "application/json" },
        });
        await response.arrayBuffer();
        if (!response.ok) {
          errors += 1;
        }
      } catch {
        errors += 1;
      } finally {
        clearTimeout(timer);
        durations.push(performance.now() - requestStarted);
      }
      if (intervalMs > 0 && index + concurrency < requests) {
        await delay(intervalMs);
      }
    }
  }));
  const elapsedMs = performance.now() - started;
  const classification = errors === 0 ? "PASSED" : "FAILED";
  output(summarizeBenchmark({
    name: benchmark,
    classification,
    environment: {
      runtime: process.version,
      platform: process.platform,
      architecture: process.arch,
      target_origin: new URL(target).origin,
    },
    workload: {
      requests,
      concurrency,
      timeout_ms: timeoutMs,
      interval_ms: intervalMs,
      method: "GET",
    },
    durationsMs: durations,
    errors,
    elapsedMs,
    resources: {
      benchmark_client_memory_bytes: process.memoryUsage().rss,
      target_memory_growth_percent: null,
      target_cpu_percent: null,
      target_database_connections: null,
    },
    thresholds: provisionalThresholds(benchmark),
  }));
  if (classification === "FAILED") {
    process.exitCode = 1;
  }
}

function targetFor(name) {
  const base = process.env.HEXSHIELD_BENCHMARK_API_BASE_URL;
  const apiPath = process.env.HEXSHIELD_BENCHMARK_API_PATH ?? "/api/v1/applications?limit=100";
  const targets = {
    api: base ? new URL(apiPath, base).toString() : null,
    worker: process.env.HEXSHIELD_BENCHMARK_WORKER_URL,
    "xds-sds": process.env.HEXSHIELD_BENCHMARK_XDS_URL,
    opa: process.env.HEXSHIELD_BENCHMARK_OPA_URL,
    envoy: process.env.HEXSHIELD_BENCHMARK_ENVOY_URL,
    "certificate-lifecycle": process.env.HEXSHIELD_BENCHMARK_CERTIFICATE_URL,
    dashboard: base ? `${base}/dashboard?limit=100` : null,
    soak: base ? `${base}/healthz` : null,
  };
  return targets[name] ?? null;
}

function provisionalThresholds(name) {
  if (name === "api") {
    return { p95_ms_max: 200, error_rate_max: 0, approval: "PRODUCT_SRE_PENDING" };
  }
  if (name === "dashboard") {
    return { p95_ms_max: 500, error_rate_max: 0, approval: "PRODUCT_SRE_PENDING" };
  }
  if (name === "soak") {
    return {
      error_rate_max: 0,
      target_resource_growth_percent_max: 10,
      target_resource_measurement: "NOT_COLLECTED_BY_HTTP_CLIENT",
      approval: "PRODUCT_SRE_PENDING",
    };
  }
  return { error_rate_max: 0, approval: "PRODUCT_SRE_PENDING" };
}

function positiveInteger(value, fallback) {
  const parsed = Number(value ?? fallback);
  if (!Number.isInteger(parsed) || parsed < 1) {
    throw new Error("benchmark numeric settings must be positive integers");
  }
  return parsed;
}

function output(value) {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

function delay(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}
