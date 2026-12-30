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
const prometheusPort = Number(process.env.HEXSHIELD_CP6_PROMETHEUS_PORT ?? 19090);
const composeEnv = {
  ...process.env,
  HEXSHIELD_DB_SECRET: process.env.HEXSHIELD_DB_SECRET ?? "hexshield-local-dev-only",
  HEXSHIELD_COMPOSE_API_PORT: String(apiPort),
};

let cleanupResult = { ok: false, skipped: false };

try {
  await compose(["--profile", "observability", "up", "-d", "--force-recreate", "hexshield-db", "hexshield-api", "hexshield-prometheus"]);
  await waitForReady(`http://127.0.0.1:${apiPort}/readyz`, (body, statusCode) => statusCode === 200 && body.includes('"ok":true'));
  await waitForReady(`http://127.0.0.1:${prometheusPort}/-/ready`, (_body, statusCode) => statusCode === 200);
  await registerReferenceApplication();
  const apiMetrics = await httpText(apiPort, "/metrics");
  const prometheusResult = await waitForPrometheusMetric("hexshield_applications_total", (value) => value >= 1);
  const infoResult = await waitForPrometheusMetric("hexshield_metrics_info", (value) => value === 1);

  cleanupResult = await cleanup();
  const ok = apiMetrics.statusCode === 200 &&
    apiMetrics.body.includes("hexshield_applications_total") &&
    prometheusResult.value >= 1 &&
    infoResult.value === 1 &&
    cleanupResult.ok;

  console.log(JSON.stringify(redactObject({
    ok,
    classification: "IMPLEMENTED_AND_RUNTIME_VERIFIED",
    verified_by_role: "Codex Goal Mode developer verification",
    qa_status: "QA_PENDING",
    qa_full_claimed: false,
    contains_prometheus_runtime_evidence: true,
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    production_ready_claimed: false,
    prometheus: {
      project,
      endpoint: "127.0.0.1 loopback",
      service: "hexshield-prometheus",
      scrape_job: "hexshield-api",
      applications_metric_count: prometheusResult.value,
      info_metric_count: infoResult.value,
    },
    cleanup: cleanupResult,
    limitations: [
      "This is local Docker Prometheus scrape evidence, not Grafana, OpenTelemetry, alerting, independent QA, UAT, or production readiness.",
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
    timeout: 120000,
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
    "Idempotency-Key": "cp6-prometheus-register-app",
    "X-Correlation-Id": "cp6-prometheus-runtime-smoke",
  });
  if (![200, 201].includes(response.statusCode)) {
    throw new Error(`application registration failed with HTTP ${response.statusCode}`);
  }
}

async function waitForPrometheusMetric(metricName, predicate) {
  return retry(async () => {
    const query = encodeURIComponent(metricName);
    const response = await httpJson(prometheusPort, "GET", `/api/v1/query?query=${query}`);
    const value = Number(response.body?.data?.result?.[0]?.value?.[1]);
    if (response.statusCode === 200 && Number.isFinite(value) && predicate(value)) {
      return { metric: metricName, value };
    }
    throw new Error(`${metricName} not ready`);
  }, { attempts: 30, intervalMs: 1000 });
}

async function waitForReady(url, predicate) {
  return retry(async () => {
    const parsed = new URL(url);
    const response = await httpText(Number(parsed.port), `${parsed.pathname}${parsed.search}`);
    if (predicate(response.body, response.statusCode)) {
      return response;
    }
    throw new Error(`${url} not ready`);
  }, { attempts: 45, intervalMs: 1000 });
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
