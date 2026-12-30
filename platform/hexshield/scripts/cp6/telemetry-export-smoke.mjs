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
const otelOtlpPort = Number(process.env.HEXSHIELD_CP6_OTEL_OTLP_PORT ?? 14318);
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

  const before = await readCollectorTelemetryCounts();
  const traceResult = await postOtlpJson("/v1/traces", buildTracePayload());
  const logResult = await postOtlpJson("/v1/logs", buildLogPayload());
  const after = await waitForTelemetryAccepted(before);

  cleanupResult = await cleanup();
  const acceptedSpans = after.acceptedSpans - before.acceptedSpans;
  const acceptedLogRecords = after.acceptedLogRecords - before.acceptedLogRecords;
  const ok = traceResult.statusCode === 200 &&
    logResult.statusCode === 200 &&
    acceptedSpans > 0 &&
    acceptedLogRecords > 0 &&
    cleanupResult.ok;

  console.log(JSON.stringify(redactObject({
    ok,
    classification: "IMPLEMENTED_AND_RUNTIME_VERIFIED",
    verified_by_role: "Codex Goal Mode developer verification",
    qa_status: "QA_PENDING",
    qa_full_claimed: false,
    contains_opentelemetry_evidence: true,
    contains_trace_export_evidence: true,
    contains_log_export_evidence: true,
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    production_ready_claimed: false,
    opentelemetry: {
      project,
      collector_service: "hexshield-otel-collector",
      health_endpoint: "127.0.0.1 loopback",
      otlp_http_endpoint: "127.0.0.1 loopback",
      metrics_endpoint: "127.0.0.1 loopback",
      trace_export_status: traceResult.statusCode,
      log_export_status: logResult.statusCode,
      accepted_spans: acceptedSpans,
      accepted_log_records: acceptedLogRecords,
    },
    cleanup: cleanupResult,
    limitations: [
      "This is local Docker OpenTelemetry trace and log export evidence, not production telemetry retention, paging, independent QA, UAT, or production readiness.",
      "The payloads are deterministic TEST_FIXTURE_ONLY telemetry records with no application secrets.",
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

function buildTracePayload() {
  const now = BigInt(Date.now()) * 1000000n;
  return {
    resourceSpans: [
      {
        resource: {
          attributes: [
            otlpString("service.name", "hexshield-api"),
            otlpString("deployment.environment", "local-docker"),
            otlpString("evidence.kind", "TEST_FIXTURE_ONLY"),
          ],
        },
        scopeSpans: [
          {
            scope: { name: "hexshield.cp6.telemetry-smoke", version: "1.0.0" },
            spans: [
              {
                traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
                spanId: "00f067aa0ba902b7",
                name: "hexshield.cp6.telemetry_export_smoke",
                kind: 2,
                startTimeUnixNano: String(now),
                endTimeUnixNano: String(now + 5000000n),
                attributes: [
                  otlpString("hexshield.correlation_id", "cp6-telemetry-export-smoke"),
                  otlpString("hexshield.evidence_class", "local_docker_runtime"),
                  otlpString("http.route", "/readyz"),
                  otlpInt("http.response.status_code", 200),
                ],
              },
            ],
          },
        ],
      },
    ],
  };
}

function buildLogPayload() {
  const now = BigInt(Date.now()) * 1000000n;
  return {
    resourceLogs: [
      {
        resource: {
          attributes: [
            otlpString("service.name", "hexshield-api"),
            otlpString("deployment.environment", "local-docker"),
            otlpString("evidence.kind", "TEST_FIXTURE_ONLY"),
          ],
        },
        scopeLogs: [
          {
            scope: { name: "hexshield.cp6.telemetry-smoke", version: "1.0.0" },
            logRecords: [
              {
                timeUnixNano: String(now),
                severityNumber: 9,
                severityText: "INFO",
                body: { stringValue: "hexshield cp6 telemetry export smoke" },
                attributes: [
                  otlpString("hexshield.correlation_id", "cp6-telemetry-export-smoke"),
                  otlpString("hexshield.evidence_class", "local_docker_runtime"),
                  otlpString("hexshield.safety", "redacted_metadata_only"),
                ],
              },
            ],
          },
        ],
      },
    ],
  };
}

function otlpString(key, value) {
  return { key, value: { stringValue: value } };
}

function otlpInt(key, value) {
  return { key, value: { intValue: value } };
}

async function waitForTelemetryAccepted(before) {
  return retry(async () => {
    const counts = await readCollectorTelemetryCounts();
    if (counts.acceptedSpans > before.acceptedSpans && counts.acceptedLogRecords > before.acceptedLogRecords) {
      return counts;
    }
    throw new Error("collector telemetry counters not ready");
  }, { attempts: 45, intervalMs: 1000 });
}

async function readCollectorTelemetryCounts() {
  const response = await httpText(otelMetricsPort, "/metrics");
  if (response.statusCode !== 200) {
    throw new Error(`collector metrics returned HTTP ${response.statusCode}`);
  }
  return {
    acceptedSpans: sumMetric(response.body, "otelcol_receiver_accepted_spans"),
    acceptedLogRecords: sumMetric(response.body, "otelcol_receiver_accepted_log_records"),
  };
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

function postOtlpJson(path, body) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(JSON.stringify(body));
    const req = request({
      method: "POST",
      hostname: "127.0.0.1",
      port: otelOtlpPort,
      path,
      headers: {
        "content-type": "application/json",
        "content-length": payload.length,
      },
    }, async (res) => {
      const chunks = [];
      for await (const chunk of res) {
        chunks.push(chunk);
      }
      resolve({ statusCode: res.statusCode, body: Buffer.concat(chunks).toString("utf8") });
    });
    req.on("error", reject);
    req.write(payload);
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

function sumMetric(text, metricName) {
  return text.split("\n")
    .filter((entry) => entry.startsWith(metricName))
    .reduce((total, entry) => {
      const value = Number(entry.trim().split(/\s+/).at(-1));
      return total + (Number.isFinite(value) ? value : 0);
    }, 0);
}

function limitText(text) {
  return text.length > 2000 ? `${text.slice(0, 2000)}...` : text;
}
