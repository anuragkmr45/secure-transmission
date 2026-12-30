import http from "node:http";
import https from "node:https";
import { readFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { redactObject } from "../logging/redaction.js";

const DEFAULT_TIMEOUT_MS = 3000;
const DEFAULT_MAX_BODY_BYTES = 4096;
const HEALTH_STATUS = Object.freeze({
  PASS: "PASS",
  FAIL: "FAIL",
});

export function createBackendHealthClientFromEnv(env = process.env) {
  const enabled = String(env.HEXSHIELD_BACKEND_HEALTH_ENABLED ?? "true").toLowerCase() !== "false";
  const timeoutMs = normalizeTimeoutMs(env.HEXSHIELD_BACKEND_HEALTH_TIMEOUT_MS);
  const maxBodyBytes = normalizeMaxBodyBytes(env.HEXSHIELD_BACKEND_HEALTH_MAX_BODY_BYTES);
  const tls = loadBackendHealthTls(env);
  return {
    enabled,
    async check(application) {
      if (!enabled) {
        return disabledBackendHealthResult(application);
      }
      return checkBackendHealth(application, { timeoutMs, maxBodyBytes, tls });
    },
  };
}

export async function runApplicationBackendHealthCheck(
  pool,
  applicationId,
  {
    generation = null,
    actor = "worker",
    correlationId = null,
    backendHealthClient = createBackendHealthClientFromEnv(),
  } = {},
) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const appResult = await client.query(
      "SELECT * FROM applications WHERE id = $1 FOR UPDATE",
      [applicationId],
    );
    const app = appResult.rows[0];
    if (!app) {
      throw Object.assign(new Error("application was not found"), {
        code: "application_not_found",
        retryable: false,
      });
    }
    if (generation !== null && Number(generation) !== Number(app.current_generation)) {
      throw Object.assign(new Error("application generation is stale"), {
        code: "application_generation_stale",
        retryable: false,
      });
    }
    if (["DISABLED", "DELETED"].includes(app.status)) {
      throw Object.assign(new Error("application backend health check is not allowed for inactive applications"), {
        code: "application_inactive_for_backend_health",
        retryable: false,
      });
    }
    const effectiveCorrelationId = correlationId ?? `backend-health-${app.id}-${app.current_generation}-${randomUUID()}`;
    const health = backendHealthClient?.enabled === false
      ? disabledBackendHealthResult(app)
      : await backendHealthClient.check(app);
    const evidence = safeBackendHealthEvidence(app, health);
    await client.query(
      `INSERT INTO application_activation_events (
        application_id, generation, event_type, status, evidence, correlation_id
       )
       VALUES ($1, $2, 'backend_health_check', $3, $4, $5)`,
      [
        app.id,
        app.current_generation,
        health.ok ? "BACKEND_HEALTHY" : "BACKEND_UNREACHABLE",
        evidence,
        effectiveCorrelationId,
      ],
    );
    await client.query(
      `UPDATE applications
       SET last_backend_health_at = now(),
           last_backend_health_status = $2,
           last_backend_health_summary = $3,
           status = CASE
             WHEN $2 = 'FAIL' AND status NOT IN (
               'DNS_OBSERVED',
               'ACTIVE',
               'FAILED',
               'WAITING_HEXDNS_APPROVAL',
               'WAITING_HEXDNS_AGENT',
               'WAITING_AUTHORITATIVE_VERIFICATION'
             ) THEN 'BACKEND_UNREACHABLE'
             WHEN $2 = 'PASS' AND status = 'BACKEND_UNREACHABLE' THEN 'VALIDATED'
             ELSE status
           END,
           updated_at = now()
       WHERE id = $1`,
      [app.id, health.ok ? HEALTH_STATUS.PASS : HEALTH_STATUS.FAIL, evidence],
    );
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('application.backend_health_checked', $1, $2, $3, $4)`,
      [actor, effectiveCorrelationId, app.id, {
        generation: app.current_generation,
        status: health.ok ? HEALTH_STATUS.PASS : HEALTH_STATUS.FAIL,
        status_code: health.status_code ?? null,
        error_code: health.error_code ?? null,
        duration_ms: health.duration_ms,
      }],
    );
    await client.query("COMMIT");
    return {
      statusCode: health.ok ? 202 : 503,
      body: {
        backend_health: {
          application_id: app.id,
          generation: app.current_generation,
          status: health.ok ? HEALTH_STATUS.PASS : HEALTH_STATUS.FAIL,
          retryable: health.ok ? false : health.retryable !== false,
          evidence,
        },
        correlation_id: effectiveCorrelationId,
      },
    };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

export async function checkBackendHealth(application, {
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxBodyBytes = DEFAULT_MAX_BODY_BYTES,
  tls = {},
  requestFn = boundedHealthRequest,
} = {}) {
  const started = Date.now();
  const endpoint = backendHealthUrl(application);
  try {
    const result = await requestFn(endpoint, {
      timeoutMs,
      maxBodyBytes,
      tls: application.backend_transport_mode === "HTTP_LEGACY" ? {} : tls,
      authority: application.backend_transport_mode === "HTTP_LEGACY" ? normalizeHealthAuthority(application.domain) : null,
    });
    const durationMs = Date.now() - started;
    return {
      ok: result.statusCode >= 200 && result.statusCode < 400,
      status_code: result.statusCode,
      duration_ms: durationMs,
      endpoint: publicEndpoint(endpoint),
      response_bytes: result.responseBytes,
      retryable: result.statusCode >= 500 || result.statusCode === 408 || result.statusCode === 429,
      error_code: result.statusCode >= 200 && result.statusCode < 400 ? null : "backend_unhealthy_status",
    };
  } catch (error) {
    return {
      ok: false,
      status_code: null,
      duration_ms: Date.now() - started,
      endpoint: publicEndpoint(endpoint),
      response_bytes: 0,
      retryable: true,
      error_code: safeBackendErrorCode(error),
    };
  }
}

function backendHealthUrl(application) {
  const base = new URL(application.backend_url);
  base.pathname = normalizeHealthPath(application.health_check_path ?? "/");
  base.search = "";
  base.hash = "";
  return base;
}

function boundedHealthRequest(url, { timeoutMs, maxBodyBytes, tls, authority = null }) {
  return new Promise((resolve, reject) => {
    const transport = url.protocol === "https:" ? https : http;
    const request = transport.request({
      method: "GET",
      protocol: url.protocol,
      hostname: url.hostname,
      port: url.port || (url.protocol === "http:" ? 80 : 443),
      path: url.pathname,
      timeout: timeoutMs,
      ca: tls.ca,
      cert: tls.cert,
      key: tls.key,
      servername: url.hostname,
      headers: {
        accept: "*/*",
        "user-agent": "hexshield-backend-health/1",
        ...(isSafeHttpAuthority(authority) ? { host: authority } : {}),
      },
    }, (response) => {
      let responseBytes = 0;
      response.on("data", (chunk) => {
        responseBytes += chunk.length;
        if (responseBytes >= maxBodyBytes) {
          request.destroy();
        }
      });
      response.on("end", () => {
        resolve({
          statusCode: response.statusCode ?? 0,
          responseBytes,
        });
      });
    });
    request.on("timeout", () => {
      request.destroy(Object.assign(new Error("backend health check timed out"), { code: "backend_health_timeout" }));
    });
    request.on("error", reject);
    request.end();
  });
}

function safeBackendHealthEvidence(application, health) {
  const safe = redactObject({
    checked_at: new Date().toISOString(),
    application_domain: application.domain,
    generation: application.current_generation,
    backend: {
      scheme: application.backend_scheme,
      host: application.backend_host,
      port: application.backend_port,
      transport_mode: application.backend_transport_mode,
      health_check_path: application.health_check_path ?? "/",
      endpoint: health.endpoint,
    },
    status: health.ok ? HEALTH_STATUS.PASS : HEALTH_STATUS.FAIL,
    status_code: health.status_code ?? null,
    duration_ms: health.duration_ms,
    response_bytes: health.response_bytes,
    error_code: health.error_code ?? null,
    retryable: health.retryable === true,
  });
  return safe;
}

function disabledBackendHealthResult(application) {
  return {
    ok: false,
    status_code: null,
    duration_ms: 0,
    endpoint: publicEndpoint(backendHealthUrl(application)),
    response_bytes: 0,
    retryable: false,
    error_code: "backend_health_disabled",
  };
}

function publicEndpoint(url) {
  return `${url.protocol}//${url.hostname}${url.port ? `:${url.port}` : ""}${url.pathname}`;
}

function normalizeHealthPath(value) {
  const path = String(value ?? "/").trim() || "/";
  return path.startsWith("/") && !path.includes("?") && !path.includes("#") ? path : "/";
}

function normalizeHealthAuthority(value) {
  const authority = String(value ?? "").trim().toLowerCase();
  return isSafeHttpAuthority(authority) ? authority : null;
}

function isSafeHttpAuthority(value) {
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(String(value ?? ""));
}

function normalizeTimeoutMs(value) {
  const timeout = Number(value ?? DEFAULT_TIMEOUT_MS);
  return Number.isInteger(timeout) && timeout >= 250 && timeout <= 30_000 ? timeout : DEFAULT_TIMEOUT_MS;
}

function normalizeMaxBodyBytes(value) {
  const max = Number(value ?? DEFAULT_MAX_BODY_BYTES);
  return Number.isInteger(max) && max >= 0 && max <= 65_536 ? max : DEFAULT_MAX_BODY_BYTES;
}

function loadBackendHealthTls(env) {
  const ca = readOptionalFile(env.HEXSHIELD_BACKEND_HEALTH_CA);
  const cert = readOptionalFile(env.HEXSHIELD_BACKEND_HEALTH_CLIENT_CERT);
  const key = readOptionalFile(env.HEXSHIELD_BACKEND_HEALTH_CLIENT_KEY);
  if ((cert && !key) || (!cert && key)) {
    throw new Error("backend health mTLS requires both client certificate and key");
  }
  return { ca, cert, key };
}

function readOptionalFile(path) {
  if (!path) {
    return undefined;
  }
  return readFileSync(path, "utf8");
}

function safeBackendErrorCode(error) {
  const code = String(error?.code ?? "backend_health_request_failed").trim().toLowerCase();
  return /^[a-z0-9_]{3,80}$/.test(code) ? code : "backend_health_request_failed";
}
