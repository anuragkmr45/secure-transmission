#!/usr/bin/env node
import { execFile } from "node:child_process";
import { request } from "node:http";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { redactObject, redactSensitive } from "../../internal/logging/redaction.js";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const composeFile = "deploy/compose/docker-compose.yml";
const project = process.env.HEXSHIELD_CP6_PROJECT ?? "hexshield-cp6";
const apiPort = Number(process.env.HEXSHIELD_CP6_API_PORT ?? 18080);
const otelHealthPort = Number(process.env.HEXSHIELD_CP6_OTEL_HEALTH_PORT ?? 13133);
const otelMetricsPort = Number(process.env.HEXSHIELD_CP6_OTEL_METRICS_PORT ?? 18888);
const composeEnv = {
  ...process.env,
  HEXSHIELD_DB_SECRET: process.env.HEXSHIELD_DB_SECRET ?? "hexshield-local-dev-only",
  HEXSHIELD_COMPOSE_API_PORT: String(apiPort),
};

let cleanupResult = { ok: false, skipped: false };

try {
  await compose([
    "--profile",
    "observability",
    "up",
    "-d",
    "--force-recreate",
    "hexshield-db",
    "hexshield-api",
    "hexshield-otel-collector",
  ]);
  await waitForReady(apiPort, "/readyz", (body, statusCode) => statusCode === 200 && body.includes('"ok":true'));
  await waitForReady(otelHealthPort, "/", (_body, statusCode) => statusCode === 200);
  await registerReferenceApplication();
  const apiMetrics = await httpText(apiPort, "/metrics");
  const collectorMetrics = await waitForCollectorMetrics();

  cleanupResult = await cleanup();
  const ok = apiMetrics.body.includes("hexshield_applications_total") &&
    collectorMetrics.receiverAcceptedMetricPoints > 0 &&
    cleanupResult.ok;

  console.log(JSON.stringify(redactObject({
    ok,
    classification: "IMPLEMENTED_AND_RUNTIME_VERIFIED",
    verified_by_role: "Codex Goal Mode developer verification",
    qa_status: "QA_PENDING",
    qa_full_claimed: false,
    contains_opentelemetry_evidence: true,
    contains_prometheus_runtime_evidence: true,
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    production_ready_claimed: false,
    opentelemetry: {
      project,
      collector_service: "hexshield-otel-collector",
      health_endpoint: "127.0.0.1 loopback",
      metrics_endpoint: "127.0.0.1 loopback",
      receiver_accepted_metric_points: collectorMetrics.receiverAcceptedMetricPoints,
      collector_metrics_endpoint_up: true,
    },
    cleanup: cleanupResult,
    limitations: [
      "This is local Docker OpenTelemetry metrics-pipeline evidence, not distributed tracing, log export, alert delivery, independent QA, UAT, or production readiness.",
      "Live HexDNS evidence and production custody gates remain external.",
    ],
  }), null, 2));
  process.exitCode = ok ? 0 : 1;
} catch (error) {
  cleanupResult = await cleanup().catch((cleanupError) => ({
    ok: false,
    error: redactSensitive(cleanupError.message),
  }));
  console.log(JSON.stringify(redactObject({
    ok: false,
    classification: "IMPLEMENTED_NOT_RUNTIME_VERIFIED",
    qa_status: "QA_PENDING",
    qa_full_claimed: false,
    error: {
      name: error.name,
      message: redactSensitive(error.message),
      code: error.code ?? null,
      stdout: limitText(redactSensitive(error.stdout ?? "")),
      stderr: limitText(redactSensitive(error.stderr ?? "")),
    },
    cleanup: cleanupResult,
  }), null, 2));
  process.exitCode = 1;
}

async function compose(args) {
  return execFileAsync("docker", ["compose", "-f", composeFile, "-p", project, ...args], {
    cwd: repoRoot,
    env: composeEnv,
    maxBuffer: 5 * 1024 * 1024,
    timeout: 150000,
  });
}

async function cleanup() {
  await compose(["--profile", "observability", "down", "--remove-orphans", "-v"]);
  return { ok: true, project, removed_project_volumes: true };
}

async function registerReferenceApplication() {
  const payload = {
    domain: "app.hexshield.test",
    environment: "dev",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_identity: "backend.hexshield.test",
    backend_url: "https://backend.hexshield.test:9443",
  };
  const response = await httpJson(apiPort, "POST", "/api/v1/applications", payload, {
    "Idempotency-Key": "cp6-otel-register-app",
    "X-Correlation-Id": "cp6-otel-runtime-smoke",
  });
  if (![200, 201].includes(response.statusCode)) {
    throw new Error(`application registration failed with HTTP ${response.statusCode}`);
  }
}

async function waitForCollectorMetrics() {
  return retry(async () => {
    const response = await httpText(otelMetricsPort, "/metrics");
    const receiverAcceptedMetricPoints = extractMetric(response.body, "otelcol_receiver_accepted_metric_points");
    if (response.statusCode === 200 && receiverAcceptedMetricPoints > 0) {
      return { receiverAcceptedMetricPoints };
    }
    throw new Error("collector metrics not ready");
  }, { attempts: 45, intervalMs: 1000 });
}

async function waitForReady(port, path, predicate) {
  return retry(async () => {
    const response = await httpText(port, path);
    if (predicate(response.body, response.statusCode)) {
      return response;
    }
    throw new Error(`${path} not ready`);
  }, { attempts: 60, intervalMs: 1000 });
}

async function retry(fn, { attempts, intervalMs }) {
  let lastError;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try {
      return await fn();
    } catch (error) {
      lastError = error;
      await new Promise((resolve) => setTimeout(resolve, intervalMs));
    }
  }
  throw lastError;
}

function extractMetric(text, metricName) {
  const line = text.split("\n").find((entry) => entry.startsWith(metricName));
  if (!line) {
    return 0;
  }
  const value = Number(line.trim().split(/\s+/).at(-1));
  return Number.isFinite(value) ? value : 0;
}

function httpJson(port, method, path, body = undefined, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = body ? Buffer.from(JSON.stringify(body)) : undefined;
    const req = request({
      method,
      hostname: "127.0.0.1",
      port,
      path,
      headers: {
        "content-type": "application/json",
        "content-length": payload?.length ?? 0,
        ...headers,
      },
    }, async (res) => {
      const chunks = [];
      for await (const chunk of res) {
        chunks.push(chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8");
      resolve({ statusCode: res.statusCode, body: text ? JSON.parse(text) : {} });
    });
    req.on("error", reject);
    if (payload) {
      req.write(payload);
    }
    req.end();
  });
}

function httpText(port, path) {
  return new Promise((resolve, reject) => {
    const req = request({ method: "GET", hostname: "127.0.0.1", port, path }, async (res) => {
      const chunks = [];
      for await (const chunk of res) {
        chunks.push(chunk);
      }
      resolve({ statusCode: res.statusCode, body: Buffer.concat(chunks).toString("utf8") });
    });
    req.on("error", reject);
    req.end();
  });
}

function limitText(text) {
  return text.length > 2000 ? `${text.slice(0, 2000)}...` : text;
}
