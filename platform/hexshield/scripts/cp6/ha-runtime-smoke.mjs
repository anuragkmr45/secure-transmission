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
const composeEnv = {
  ...process.env,
  HEXSHIELD_DB_SECRET: process.env.HEXSHIELD_DB_SECRET ?? "hexshield-local-dev-only",
  HEXSHIELD_COMPOSE_API_PORT: String(apiPort),
};

let cleanupResult = { ok: false, skipped: false };

try {
  await compose(["--profile", "ha", "up", "-d", "--force-recreate", "hexshield-db", "hexshield-api"]);
  await waitForPrimaryReady();
  await compose(["--profile", "ha", "up", "-d", "--force-recreate", "hexshield-worker", "hexshield-api-secondary", "hexshield-worker-secondary"]);
  await waitForSecondaryReady();

  const before = await operationsSummary();
  await registerReferenceApplication();
  const primaryApplications = await listPrimaryApplications();
  const secondaryApplications = await waitForSecondaryApplication("app.hexshield.test");
  const processedOutbox = await waitForProcessedOutbox(before.operations.outbox_processed);
  const runningServices = await runningComposeServices();

  cleanupResult = await cleanup();
  const ok = primaryApplications.applications.some((app) => app.domain === "app.hexshield.test") &&
    secondaryApplications.applications.some((app) => app.domain === "app.hexshield.test") &&
    processedOutbox.operations.outbox_processed > before.operations.outbox_processed &&
    ["hexshield-api", "hexshield-api-secondary", "hexshield-worker", "hexshield-worker-secondary"].every((service) => runningServices.includes(service)) &&
    cleanupResult.ok;

  console.log(JSON.stringify(redactObject({
    ok,
    classification: "IMPLEMENTED_AND_RUNTIME_VERIFIED",
    verified_by_role: "Codex Goal Mode developer verification",
    qa_status: "QA_PENDING",
    qa_full_claimed: false,
    contains_ha_evidence: true,
    contains_multi_api_evidence: true,
    contains_multi_worker_evidence: true,
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    production_ready_claimed: false,
    ha_runtime: {
      project,
      profile: "ha",
      primary_api_endpoint: "127.0.0.1 loopback",
      secondary_api_endpoint: "internal-compose-network-only",
      primary_application_count: primaryApplications.applications.length,
      secondary_application_count: secondaryApplications.applications.length,
      outbox_processed_before: before.operations.outbox_processed,
      outbox_processed_after: processedOutbox.operations.outbox_processed,
      running_services: runningServices.filter((service) => service.startsWith("hexshield-")),
    },
    cleanup: cleanupResult,
    limitations: [
      "This is local Docker multi-API and multi-worker runtime evidence, not production load-balancer, database HA, failover, independent QA, UAT, or production readiness.",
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
    maxBuffer: 10 * 1024 * 1024,
    timeout: 150000,
  });
}

async function cleanup() {
  await compose(["--profile", "ha", "down", "--remove-orphans", "-v"]);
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
    "Idempotency-Key": "cp6-ha-register-app",
    "X-Correlation-Id": "cp6-ha-runtime-smoke",
  });
  if (![200, 201].includes(response.statusCode)) {
    throw new Error(`application registration failed with HTTP ${response.statusCode}`);
  }
}

async function listPrimaryApplications() {
  const response = await httpJson(apiPort, "GET", "/api/v1/applications");
  if (response.statusCode !== 200) {
    throw new Error(`primary application list failed with HTTP ${response.statusCode}`);
  }
  return response.body;
}

async function waitForSecondaryApplication(domain) {
  return retry(async () => {
    const response = await secondaryHttpJson("/api/v1/applications");
    if (response.statusCode === 200 && response.body?.applications?.some((app) => app.domain === domain)) {
      return response.body;
    }
    throw new Error("secondary API has not observed reference application");
  }, { attempts: 30, intervalMs: 1000 });
}

async function operationsSummary() {
  const response = await httpJson(apiPort, "GET", "/api/v1/operations/summary");
  if (response.statusCode !== 200) {
    throw new Error(`operations summary failed with HTTP ${response.statusCode}`);
  }
  return response.body;
}

async function waitForProcessedOutbox(previousProcessed) {
  return retry(async () => {
    const summary = await operationsSummary();
    if (summary.operations.outbox_processed > previousProcessed) {
      return summary;
    }
    throw new Error("outbox was not processed by the worker set");
  }, { attempts: 45, intervalMs: 1000 });
}

async function waitForPrimaryReady() {
  return retry(async () => {
    const response = await httpJson(apiPort, "GET", "/readyz");
    if (response.statusCode === 200 && response.body?.ok === true) {
      return response;
    }
    throw new Error("primary API not ready");
  }, { attempts: 60, intervalMs: 1000 });
}

async function waitForSecondaryReady() {
  return retry(async () => {
    const response = await secondaryHttpJson("/readyz");
    if (response.statusCode === 200 && response.body?.ok === true) {
      return response;
    }
    throw new Error("secondary API not ready");
  }, { attempts: 45, intervalMs: 1000 });
}

async function secondaryHttpJson(path) {
  const script = [
    "fetch(`http://127.0.0.1:8080${process.argv[1]}`)",
    ".then(async (response) => {",
    "  const text = await response.text();",
    "  console.log(JSON.stringify({ statusCode: response.status, body: text ? JSON.parse(text) : {} }));",
    "  process.exit(response.ok ? 0 : 1);",
    "})",
    ".catch((error) => { console.error(error.message); process.exit(1); });",
  ].join("\n");
  const { stdout } = await compose(["exec", "-T", "hexshield-api-secondary", "node", "-e", script, path]);
  return JSON.parse(stdout);
}

async function runningComposeServices() {
  const { stdout } = await compose(["ps", "--services", "--filter", "status=running"]);
  return stdout.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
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

function limitText(text) {
  return text.length > 2000 ? `${text.slice(0, 2000)}...` : text;
}
