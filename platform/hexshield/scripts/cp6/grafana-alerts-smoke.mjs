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
const grafanaPort = Number(process.env.HEXSHIELD_CP6_GRAFANA_PORT ?? 13000);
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
    "hexshield-prometheus",
    "hexshield-grafana",
  ]);
  await waitForReady(apiPort, "/readyz", (body, statusCode) => statusCode === 200 && body.includes('"ok":true'));
  await waitForReady(prometheusPort, "/-/ready", (_body, statusCode) => statusCode === 200);
  await waitForReady(grafanaPort, "/api/health", (body, statusCode) => statusCode === 200 && body.includes('"database"'));
  await registerReferenceApplication();

  const metric = await waitForPrometheusMetric("hexshield_applications_total", (value) => value >= 1);
  const rules = await waitForPrometheusRules();
  const dashboard = await waitForGrafanaDashboard();
  const datasource = await waitForGrafanaDatasource();

  cleanupResult = await cleanup();
  const ok = metric.value >= 1 &&
    rules.alerts.includes("HexShieldOutboxPending") &&
    rules.alerts.includes("HexShieldMetricsMissing") &&
    rules.alerts.includes("HexShieldProductionReadyClaim") &&
    dashboard.title === "HexShield Operations" &&
    datasource.name === "HexShield Prometheus" &&
    cleanupResult.ok;

  console.log(JSON.stringify(redactObject({
    ok,
    classification: "IMPLEMENTED_AND_RUNTIME_VERIFIED",
    verified_by_role: "Codex Goal Mode developer verification",
    qa_status: "QA_PENDING",
    qa_full_claimed: false,
    contains_prometheus_runtime_evidence: true,
    contains_grafana_evidence: true,
    contains_alert_rule_evidence: true,
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    production_ready_claimed: false,
    prometheus: {
      project,
      applications_metric_count: metric.value,
      loaded_alerts: rules.alerts,
    },
    grafana: {
      endpoint: "127.0.0.1 loopback",
      dashboard_uid: dashboard.uid,
      dashboard_title: dashboard.title,
      datasource_name: datasource.name,
    },
    cleanup: cleanupResult,
    limitations: [
      "This is local Docker Grafana and Prometheus alert-rule evidence, not alert delivery, OpenTelemetry, independent QA, UAT, or production readiness.",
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
    "Idempotency-Key": "cp6-grafana-alerts-register-app",
    "X-Correlation-Id": "cp6-grafana-alerts-smoke",
  });
  if (![200, 201].includes(response.statusCode)) {
    throw new Error(`application registration failed with HTTP ${response.statusCode}`);
  }
}

async function waitForPrometheusMetric(metricName, predicate) {
  return retry(async () => {
    const response = await httpJson(prometheusPort, "GET", `/api/v1/query?query=${encodeURIComponent(metricName)}`);
    const value = Number(response.body?.data?.result?.[0]?.value?.[1]);
    if (response.statusCode === 200 && Number.isFinite(value) && predicate(value)) {
      return { metric: metricName, value };
    }
    throw new Error(`${metricName} not ready`);
  }, { attempts: 30, intervalMs: 1000 });
}

async function waitForPrometheusRules() {
  return retry(async () => {
    const response = await httpJson(prometheusPort, "GET", "/api/v1/rules?type=alert");
    const groups = response.body?.data?.groups ?? [];
    const alerts = groups.flatMap((group) => group.rules ?? []).map((rule) => rule.name).filter(Boolean);
    if (response.statusCode === 200 && alerts.includes("HexShieldMetricsMissing")) {
      return { alerts };
    }
    throw new Error("prometheus alert rules not loaded");
  }, { attempts: 30, intervalMs: 1000 });
}

async function waitForGrafanaDashboard() {
  return retry(async () => {
    const response = await httpJson(grafanaPort, "GET", "/api/dashboards/uid/hexshield-operations");
    const dashboard = response.body?.dashboard;
    if (response.statusCode === 200 && dashboard?.title === "HexShield Operations") {
      return { uid: dashboard.uid, title: dashboard.title };
    }
    throw new Error("grafana dashboard not provisioned");
  }, { attempts: 45, intervalMs: 1000 });
}

async function waitForGrafanaDatasource() {
  return retry(async () => {
    const response = await httpJson(grafanaPort, "GET", "/api/datasources/uid/hexshield-prometheus");
    if (response.statusCode === 200 && response.body?.name === "HexShield Prometheus") {
      return { name: response.body.name };
    }
    throw new Error("grafana datasource not provisioned");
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
