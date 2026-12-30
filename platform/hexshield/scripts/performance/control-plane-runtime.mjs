#!/usr/bin/env node
import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readdir } from "node:fs/promises";
import { performance } from "node:perf_hooks";
import { promisify } from "node:util";

import { createServer } from "../../services/api/server.js";
import { createPool, runMigrations } from "../../internal/control-plane/db.js";
import { processOutboxOnce } from "../../internal/control-plane/worker.js";
import { percentile } from "../../internal/observability/benchmark-result.js";

const execFileAsync = promisify(execFile);
const mode = process.argv[2] ?? "api";
const supportedModes = new Set(["api", "dashboard", "worker", "soak"]);
const containerName = `hexshield-performance-${mode}-${process.pid}`;
const postgresImage = "postgres:16-alpine@sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777";
const databaseCredential = randomBytes(32).toString("base64url");
const commit = await gitHead();
let databaseStarted = false;
let pool;
let server;
let stage = "validate";

if (!supportedModes.has(mode)) {
  throw new Error(`unsupported control-plane benchmark ${mode}`);
}

try {
  stage = "start_database";
  await startDatabase();
  databaseStarted = true;
  stage = "connect_database";
  const port = await databasePort();
  pool = createPool(`postgres://hexshield:${databaseCredential}@127.0.0.1:${port}/hexshield`, {
    purpose: "api",
    deploymentProfile: "lab",
    allowPlaintextLab: true,
  });
  stage = "migrate";
  await runMigrations(pool);

  let result;
  if (mode === "worker") {
    stage = "seed_worker";
    await seedWorker();
    stage = "benchmark_worker";
    result = await benchmarkWorker();
  } else {
    stage = "seed_api";
    await seedApi(mode === "soak" ? soakApplicationCount() : applicationCount());
    if (mode !== "soak") {
      await seedOutbox(operationsEventCount(), "PROCESSED");
    }
    stage = "start_api";
    server = await createServer({
      pool,
      migrate: false,
      env: {
        HEXSHIELD_AUTH_MODE: "disabled",
        HEXSHIELD_AUTH_REQUIRED: "false",
        HEXSHIELD_AUTH_LAB_OPT_OUT: "true",
      },
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    stage = `benchmark_${mode}`;
    result = mode === "soak" ? await benchmarkSoak() : await benchmarkApi(mode);
  }

  process.stdout.write(`${JSON.stringify({
    schema_version: 2,
    benchmark: `control-plane-${mode}`,
    classification: result.passed ? "PASSED" : "FAILED",
    commit,
    measured_at: new Date().toISOString(),
    environment: {
      runtime: process.version,
      platform: process.platform,
      architecture: process.arch,
      database: "PostgreSQL 16 disposable local container",
      target: "in-process HexShield API with real PostgreSQL",
    },
    ...result,
    contains_fixture_evidence: false,
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    production_gate_eligible: false,
    objectives: "PROVISIONAL_PRODUCT_SRE_APPROVAL_PENDING",
  }, null, 2)}\n`);
  process.exitCode = result.passed ? 0 : 1;
} catch (error) {
  process.stderr.write(`${JSON.stringify({
    schema_version: 2,
    benchmark: `control-plane-${mode}`,
    classification: "FAILED",
    stage,
    failure_code: safeCode(error),
    details: safeDetails(error),
    sensitive_connection_details_withheld: true,
    production_gate_eligible: false,
  })}\n`);
  process.exitCode = 1;
} finally {
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  if (pool) {
    await pool.end().catch(() => {});
  }
  if (databaseStarted) {
    await execFileAsync("docker", ["rm", "-f", containerName], { timeout: 15000 }).catch(() => {});
  }
}

async function startDatabase() {
  await execFileAsync("docker", [
    "run",
    "--detach",
    "--rm",
    "--name",
    containerName,
    "--label",
    "com.hexshield.qa.project=security-performance",
    "--read-only",
    "--tmpfs",
    "/tmp:rw,noexec,nosuid,size=32m",
    "--tmpfs",
    "/run/postgresql:rw,noexec,nosuid,size=8m",
    "--tmpfs",
    "/var/lib/postgresql/data:rw,nosuid,size=1536m",
    "--security-opt",
    "no-new-privileges",
    "--memory",
    "2g",
    "-e",
    "POSTGRES_USER=hexshield",
    "-e",
    `POSTGRES_PASSWORD=${databaseCredential}`,
    "-e",
    "POSTGRES_DB=hexshield",
    "-p",
    "127.0.0.1::5432",
    postgresImage,
  ], { timeout: 30000 });
  for (let attempt = 0; attempt < 80; attempt += 1) {
    const ready = await execFileAsync("docker", [
      "exec",
      containerName,
      "pg_isready",
      "-h",
      "127.0.0.1",
      "-p",
      "5432",
      "-U",
      "hexshield",
      "-d",
      "hexshield",
    ], { timeout: 5000 }).then(() => true).catch(() => false);
    if (ready) {
      return;
    }
    await delay(250);
  }
  throw new Error("performance database did not become ready");
}

async function databasePort() {
  const { stdout } = await execFileAsync("docker", ["port", containerName, "5432/tcp"]);
  const port = Number(stdout.trim().split(":").at(-1));
  if (!Number.isInteger(port)) {
    throw new Error("performance database port was unavailable");
  }
  return port;
}

async function seedApi(count) {
  await pool.query(
    `INSERT INTO applications (
       domain, name, environment, site, gateway_cluster, backend_identity, backend_url,
       backend_scheme, backend_host, backend_port, backend_transport_mode,
       health_check_path, backend_isolation_mode,
       status, current_generation, last_probe_status, last_probe_summary
     )
     SELECT
       'app-' || value || '.hexshield.test',
       'Performance App ' || value,
       'performance',
       'local',
       'gateway-a',
       'backend.hexshield.test',
       'https://backend.hexshield.test',
       'https',
       'backend.hexshield.test',
       443,
       'MTLS',
       '/',
       'disabled',
       CASE WHEN value % 3 = 0 THEN 'ACTIVE' ELSE 'VALIDATED' END,
       1,
       CASE WHEN value % 3 = 0 THEN 'PASS' ELSE NULL END,
       '{}'::jsonb
     FROM generate_series(1, $1) AS value`,
    [count],
  );
  await pool.query(
    `INSERT INTO application_generations (application_id, generation, desired_state, status)
     SELECT id, 1, jsonb_build_object('domain', domain), status
     FROM applications`,
  );
  await pool.query(
    `INSERT INTO application_activation_events (
       application_id, generation, event_type, status, evidence, correlation_id
     )
     SELECT id, 1, 'application_activation',
            CASE WHEN status = 'ACTIVE' THEN 'ACTIVE' ELSE 'PENDING' END,
            '{}'::jsonb, 'performance-seed'
     FROM applications`,
  );
  await pool.query("ANALYZE applications");
  await pool.query("ANALYZE application_activation_events");
}

async function seedWorker() {
  const app = await pool.query(
    `INSERT INTO applications (
       domain, name, environment, site, gateway_cluster, backend_identity, backend_url,
       backend_scheme, backend_host, backend_port, backend_transport_mode,
       health_check_path, backend_isolation_mode
     ) VALUES (
       'worker-performance.hexshield.test', 'Worker Performance App', 'performance', 'local',
       'gateway-a', 'backend.hexshield.test', 'https://backend.hexshield.test',
       'https', 'backend.hexshield.test', 443, 'MTLS', '/', 'disabled'
     ) RETURNING id`,
  );
  await seedOutbox(workerEventCount(), "PROCESSED", app.rows[0].id);
  await seedOutbox(workerPendingCount(), "PENDING", app.rows[0].id);
  await pool.query("ANALYZE outbox_events");
}

async function seedOutbox(count, status, aggregateId = null) {
  const id = aggregateId ?? (await pool.query("SELECT id FROM applications ORDER BY id LIMIT 1")).rows[0].id;
  await pool.query(
    `INSERT INTO outbox_events (
       topic, aggregate_type, aggregate_id, payload, status, processed_at
     )
     SELECT 'performance.noop', 'application', $1, '{}'::jsonb, $2,
            CASE WHEN $2 = 'PROCESSED' THEN now() ELSE NULL END
     FROM generate_series(1, $3)`,
    [id, status, count],
  );
}

async function benchmarkApi(selectedMode) {
  const base = `http://127.0.0.1:${server.address().port}`;
  const requestCount = positiveInteger(process.env.HEXSHIELD_BENCHMARK_REQUESTS, 200);
  const concurrency = positiveInteger(process.env.HEXSHIELD_BENCHMARK_CONCURRENCY, 20);
  const resourcesBefore = resourceSnapshot();
  const scenarios = selectedMode === "dashboard"
    ? [{ name: "dashboard_page_100", path: "/dashboard?limit=100", p95Max: 500, bytesMax: 512000 }]
    : [
        { name: "application_list_page_100", path: "/api/v1/applications?limit=100", p95Max: 200, bytesMax: 512000 },
        { name: "activation_list_page_100", path: "/api/v1/activations?limit=100", p95Max: 500, bytesMax: 512000 },
        { name: "operations_summary", path: "/api/v1/operations/summary", p95Max: 100, bytesMax: 512000 },
      ];
  const results = [];
  for (const scenario of scenarios) {
    results.push(await runHttpScenario(base, scenario, requestCount, concurrency));
  }
  if (selectedMode === "api") {
    results.push(await runCreateScenario(base, Math.min(requestCount, 100), concurrency));
  }
  const resourcesAfter = resourceSnapshot();
  const databaseConnections = {
    total: pool.totalCount,
    idle: pool.idleCount,
    waiting: pool.waitingCount,
  };
  return {
    passed: results.every((result) => result.threshold_result === "PASS")
      && databaseConnections.waiting === 0,
    workload: {
      applications: applicationCount(),
      outbox_events: operationsEventCount(),
      requests_per_scenario: requestCount,
      concurrency,
    },
    results,
    resources: resourceDelta(resourcesBefore, resourcesAfter, databaseConnections),
  };
}

async function runHttpScenario(base, scenario, requests, concurrency) {
  const measurement = await concurrentRequests({
    requests,
    concurrency,
    request: () => fetch(new URL(scenario.path, base), {
      headers: { accept: scenario.path.startsWith("/dashboard") ? "text/html" : "application/json" },
    }),
  });
  const thresholdPass = measurement.errors === 0
    && measurement.p95_ms <= scenario.p95Max
    && measurement.max_response_bytes <= scenario.bytesMax;
  return {
    scenario: scenario.name,
    method: "GET",
    path: scenario.path,
    ...measurement,
    thresholds: {
      p95_ms_max: scenario.p95Max,
      error_rate_max: 0,
      response_bytes_max: scenario.bytesMax,
    },
    threshold_result: thresholdPass ? "PASS" : "FAIL",
  };
}

async function runCreateScenario(base, requests, concurrency) {
  let sequence = 0;
  const measurement = await concurrentRequests({
    requests,
    concurrency,
    request: () => {
      sequence += 1;
      const body = JSON.stringify({
        domain: `created-${process.pid}-${sequence}.hexshield.test`,
        environment: "dev",
        site: "lab",
        gateway_cluster: "gateway-a",
        backend_identity: "backend.hexshield.test",
        backend_url: "https://backend.hexshield.test",
      });
      return fetch(new URL("/api/v1/applications", base), {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "idempotency-key": `performance-create-${process.pid}-${sequence}`,
          "x-correlation-id": `performance-create-${sequence}`,
        },
        body,
      });
    },
  });
  const p95Max = 250;
  return {
    scenario: "application_create",
    method: "POST",
    path: "/api/v1/applications",
    ...measurement,
    thresholds: { p95_ms_max: p95Max, error_rate_max: 0 },
    threshold_result: measurement.errors === 0 && measurement.p95_ms <= p95Max ? "PASS" : "FAIL",
  };
}

async function concurrentRequests({ requests, concurrency, request }) {
  const durations = [];
  const responseBytes = [];
  let errors = 0;
  let cursor = 0;
  const started = performance.now();
  await Promise.all(Array.from({ length: concurrency }, async () => {
    while (true) {
      const index = cursor;
      cursor += 1;
      if (index >= requests) {
        break;
      }
      const requestStarted = performance.now();
      try {
        const response = await request(index);
        const body = await response.arrayBuffer();
        responseBytes.push(body.byteLength);
        if (!response.ok) {
          errors += 1;
        }
      } catch {
        errors += 1;
        responseBytes.push(0);
      }
      durations.push(performance.now() - requestStarted);
    }
  }));
  const elapsedMs = performance.now() - started;
  return {
    requests,
    errors,
    error_rate: Number((errors / requests).toFixed(6)),
    elapsed_ms: rounded(elapsedMs),
    requests_per_second: rounded(requests / (elapsedMs / 1000)),
    p50_ms: percentile(durations, 0.5),
    p95_ms: percentile(durations, 0.95),
    p99_ms: percentile(durations, 0.99),
    max_response_bytes: Math.max(...responseBytes),
  };
}

async function benchmarkWorker() {
  const explain = await pool.query(
    `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
     SELECT id
     FROM outbox_events
     WHERE (
       (status IN ('PENDING', 'FAILED_RETRYABLE') AND (next_attempt_at IS NULL OR next_attempt_at <= now()))
       OR (status = 'PROCESSING' AND lease_expires_at <= now())
     )
     ORDER BY created_at ASC, id ASC
     LIMIT 100
     FOR UPDATE SKIP LOCKED`,
  );
  const plan = explain.rows[0]["QUERY PLAN"][0];
  const resourcesBefore = resourceSnapshot();
  const started = performance.now();
  const processed = await processOutboxOnce(pool, {
    handlers: { "performance.noop": async () => {} },
    workerId: "performance-worker",
    limit: workerPendingCount(),
  });
  const elapsedMs = performance.now() - started;
  const resourcesAfter = resourceSnapshot();
  const claimThreshold = 20;
  const throughputThreshold = 100;
  const throughput = processed.processed / (elapsedMs / 1000);
  const usesIndex = JSON.stringify(plan.Plan).includes("Index");
  const passed = plan["Execution Time"] <= claimThreshold
    && throughput >= throughputThreshold
    && processed.processed === workerPendingCount()
    && usesIndex;
  return {
    passed,
    workload: {
      mixed_status_events: workerEventCount() + workerPendingCount(),
      pending_events: workerPendingCount(),
      worker_batch_limit: workerPendingCount(),
    },
    results: [{
      scenario: "outbox_claim_and_batch",
      claim_execution_ms: rounded(plan["Execution Time"]),
      claim_planning_ms: rounded(plan["Planning Time"]),
      claim_plan_uses_index: usesIndex,
      processed_events: processed.processed,
      batch_elapsed_ms: rounded(elapsedMs),
      events_per_second: rounded(throughput),
      thresholds: {
        claim_execution_ms_max: claimThreshold,
        events_per_second_min: throughputThreshold,
      },
      threshold_result: passed ? "PASS" : "FAIL",
    }],
    resources: resourceDelta(resourcesBefore, resourcesAfter, {
      total: pool.totalCount,
      idle: pool.idleCount,
      waiting: pool.waitingCount,
    }),
  };
}

async function benchmarkSoak() {
  const base = `http://127.0.0.1:${server.address().port}`;
  const durationSeconds = positiveInteger(
    process.env.HEXSHIELD_BENCHMARK_SOAK_SECONDS,
    30 * 60,
  );
  const intervalMs = positiveInteger(process.env.HEXSHIELD_BENCHMARK_SOAK_INTERVAL_MS, 250);
  const concurrency = positiveInteger(process.env.HEXSHIELD_BENCHMARK_CONCURRENCY, 4);
  const deadline = performance.now() + durationSeconds * 1000;
  const samples = [];
  const durations = [];
  let errors = 0;
  let requests = 0;
  let maxQueue = 0;
  let sampling = true;
  const sampler = (async () => {
    while (sampling) {
      const queue = Number((await pool.query(
        "SELECT count(*)::int AS count FROM outbox_events WHERE status IN ('PENDING', 'FAILED_RETRYABLE')",
      )).rows[0].count);
      maxQueue = Math.max(maxQueue, queue);
      samples.push({
        elapsed_seconds: rounded((performance.now() - (deadline - durationSeconds * 1000)) / 1000),
        rss_bytes: process.memoryUsage().rss,
        file_descriptors: await fileDescriptorCount(),
        database_connections: pool.totalCount,
        database_waiting: pool.waitingCount,
        pending_queue: queue,
      });
      await delay(Math.min(5000, intervalMs * 4));
    }
  })();
  const workers = Array.from({ length: concurrency }, async (_, worker) => {
    while (performance.now() < deadline) {
      const started = performance.now();
      const path = (requests + worker) % 2 === 0
        ? "/api/v1/applications?limit=100"
        : "/api/v1/activations?limit=100";
      try {
        const response = await fetch(new URL(path, base));
        await response.arrayBuffer();
        if (!response.ok) {
          errors += 1;
        }
      } catch {
        errors += 1;
      }
      requests += 1;
      durations.push(performance.now() - started);
      await delay(intervalMs);
    }
  });
  const cpuBefore = process.cpuUsage();
  const measuredStarted = performance.now();
  await Promise.all(workers);
  const elapsedMs = performance.now() - measuredStarted;
  const cpu = process.cpuUsage(cpuBefore);
  sampling = false;
  await sampler;
  const postWarmup = samples.slice(Math.max(1, Math.floor(samples.length * 0.1)));
  const rssGrowth = endpointGrowth(postWarmup.map((sample) => sample.rss_bytes));
  const fdValues = postWarmup.map((sample) => sample.file_descriptors).filter(Number.isFinite);
  const fdGrowth = endpointGrowth(fdValues);
  const connectionGrowth = endpointGrowth(postWarmup.map((sample) => sample.database_connections));
  const queueGrowth = endpointGrowth(postWarmup.map((sample) => sample.pending_queue));
  const growthThreshold = 10;
  const passed = errors === 0
    && rssGrowth <= growthThreshold
    && (fdGrowth === null || fdGrowth <= growthThreshold)
    && connectionGrowth <= growthThreshold
    && queueGrowth <= growthThreshold
    && pool.waitingCount === 0;
  return {
    passed,
    workload: {
      duration_seconds: durationSeconds,
      interval_ms: intervalMs,
      concurrency,
      applications: soakApplicationCount(),
      routes: ["/api/v1/applications?limit=100", "/api/v1/activations?limit=100"],
    },
    results: [{
      scenario: "bounded_control_plane_soak",
      requests,
      errors,
      error_rate: Number((errors / Math.max(1, requests)).toFixed(6)),
      elapsed_ms: rounded(elapsedMs),
      requests_per_second: rounded(requests / (elapsedMs / 1000)),
      p50_ms: percentile(durations, 0.5),
      p95_ms: percentile(durations, 0.95),
      p99_ms: percentile(durations, 0.99),
      cpu_percent: rounded(((cpu.user + cpu.system) / 1000 / elapsedMs) * 100),
      rss_growth_percent: rssGrowth,
      file_descriptor_growth_percent: fdGrowth,
      database_connection_growth_percent: connectionGrowth,
      pending_queue_growth_percent: queueGrowth,
      max_pending_queue: maxQueue,
      sample_count: samples.length,
      thresholds: {
        error_rate_max: 0,
        post_warmup_resource_growth_percent_max: growthThreshold,
        database_waiting_max: 0,
      },
      threshold_result: passed ? "PASS" : "FAIL",
    }],
    resources: {
      first_post_warmup_sample: postWarmup[0] ?? null,
      final_sample: postWarmup.at(-1) ?? null,
      database_waiting: pool.waitingCount,
      sample_interval_seconds: Math.min(5, intervalMs * 4 / 1000),
      growth_method: "first post-warmup sample compared with final sample",
    },
  };
}

function resourceSnapshot() {
  return {
    memory: process.memoryUsage(),
    cpu: process.cpuUsage(),
    measured_at: performance.now(),
  };
}

function resourceDelta(before, after, databaseConnections) {
  const elapsedMs = after.measured_at - before.measured_at;
  const cpuUserMicros = after.cpu.user - before.cpu.user;
  const cpuSystemMicros = after.cpu.system - before.cpu.system;
  return {
    rss_before_bytes: before.memory.rss,
    rss_after_bytes: after.memory.rss,
    rss_growth_percent: growth(before.memory.rss, after.memory.rss),
    heap_used_before_bytes: before.memory.heapUsed,
    heap_used_after_bytes: after.memory.heapUsed,
    cpu_percent: rounded(((cpuUserMicros + cpuSystemMicros) / 1000 / elapsedMs) * 100),
    database_connections: databaseConnections,
  };
}

async function fileDescriptorCount() {
  if (process.platform === "linux") {
    return readdir("/proc/self/fd").then((entries) => entries.length).catch(() => null);
  }
  return execFileAsync("lsof", ["-p", String(process.pid), "-Fn"], {
    timeout: 5000,
    maxBuffer: 2 * 1024 * 1024,
  }).then(({ stdout }) => stdout.split("\n").filter((line) => line.startsWith("f")).length)
    .catch(() => null);
}

function endpointGrowth(values) {
  if (values.length < 2) {
    return null;
  }
  return growth(values[0], values.at(-1));
}

function growth(before, after) {
  if (!Number.isFinite(before) || !Number.isFinite(after) || before === 0) {
    return before === after ? 0 : null;
  }
  return rounded(((after - before) / before) * 100);
}

function positiveInteger(value, fallback) {
  const number = Number(value ?? fallback);
  if (!Number.isInteger(number) || number < 1) {
    throw new Error("benchmark numeric settings must be positive integers");
  }
  return number;
}

function applicationCount() {
  return positiveInteger(process.env.HEXSHIELD_BENCHMARK_APPLICATIONS, 10_000);
}

function soakApplicationCount() {
  return positiveInteger(process.env.HEXSHIELD_BENCHMARK_SOAK_APPLICATIONS, 1_000);
}

function operationsEventCount() {
  return positiveInteger(process.env.HEXSHIELD_BENCHMARK_OPERATIONS_EVENTS, 100_000);
}

function workerEventCount() {
  return positiveInteger(process.env.HEXSHIELD_BENCHMARK_WORKER_EVENTS, 1_000_000);
}

function workerPendingCount() {
  return positiveInteger(process.env.HEXSHIELD_BENCHMARK_WORKER_PENDING, 1_000);
}

function rounded(value) {
  return Number(Number(value).toFixed(3));
}

function delay(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

async function gitHead() {
  return execFileAsync("git", ["rev-parse", "HEAD"], { timeout: 5000 })
    .then(({ stdout }) => stdout.trim())
    .catch(() => "WORKTREE");
}

function safeCode(error) {
  return typeof error?.code === "string" && /^[A-Z0-9_-]+$/.test(error.code)
    ? error.code
    : "CONTROL_PLANE_BENCHMARK_FAILED";
}

function safeDetails(error) {
  return `${error?.message ?? "benchmark failed"}\n${error?.stderr ?? ""}\n${error?.stdout ?? ""}`
    .replaceAll(/postgres(?:ql)?:\/\/[^\s]+/gi, "postgres://REDACTED")
    .replaceAll(/(password|secret|token|authorization|private[_ -]?key)[=: ]+[^\s]+/gi, "$1=REDACTED")
    .split("\n")
    .filter(Boolean)
    .slice(-8)
    .join("\n");
}
