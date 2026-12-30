#!/usr/bin/env node
import { timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import http from "node:http";

import { redactObject, redactSensitive, safePublicErrorCode } from "../../internal/logging/redaction.js";

const port = Number(process.env.PORT ?? 8087);
const DEFAULT_MAX_BODY_BYTES = 64 * 1024;
const DEFAULT_JSON_TIMEOUT_MS = 5000;
const DEFAULT_MAX_ALERTS_PER_REQUEST = 50;
const DEFAULT_MAX_RETAINED_ALERTS = 200;
const MAX_TEXT_LENGTH = 512;

export function createServer({ env = process.env, received = [], rejected = [] } = {}) {
  const config = normalizeAlertWebhookConfig(env);

  return http.createServer(async (request, response) => {
    try {
      if (request.method === "GET" && request.url === "/healthz") {
        return sendJson(response, 200, { ok: true });
      }
      if (request.method === "GET" && request.url === "/alerts") {
        const authorization = authorizeWebhook(request, config);
        if (!authorization.ok) {
          recordRejectedAlert(rejected, config, request, authorization);
          return sendJson(response, authorization.statusCode, { ok: false, error: authorization.error, code: authorization.code });
        }
        return sendJson(response, 200, {
          ok: true,
          received_count: received.length,
          rejected_count: rejected.length,
          retained_limit: config.maxRetainedAlerts,
          alerts: received,
          rejected_alerts: rejected,
        });
      }
      if (request.method === "POST" && request.url === "/alertmanager/webhook") {
        const authorization = authorizeWebhook(request, config);
        if (!authorization.ok) {
          recordRejectedAlert(rejected, config, request, authorization);
          return sendJson(response, authorization.statusCode, { ok: false, error: authorization.error, code: authorization.code });
        }
        const body = await readJson(request, config);
        const requestedAlerts = Array.isArray(body.alerts) ? body.alerts : [];
        if (requestedAlerts.length > config.maxAlertsPerRequest) {
          recordRejectedAlert(rejected, config, request, {
            statusCode: 413,
            code: "alert_batch_too_large",
          });
          return sendJson(response, 413, {
            ok: false,
            error: "too many alerts",
            code: "alert_batch_too_large",
          });
        }
        const alerts = requestedAlerts.map(safeAlert);
        received.push(...alerts);
        pruneRetainedAlerts(received, config.maxRetainedAlerts);
        return sendJson(response, 202, { ok: true, accepted_count: alerts.length, retained_count: received.length });
      }
      return sendJson(response, 404, { ok: false, error: "not_found", code: "not_found" });
    } catch (error) {
      if (error instanceof AlertWebhookRequestError) {
        recordRejectedAlert(rejected, config, request, error);
        return sendJson(response, error.statusCode, { ok: false, error: error.publicMessage, code: error.code });
      }
      return sendJson(response, 500, { ok: false, error: "alert_webhook_failed", code: safePublicErrorCode(error?.code) });
    }
  });
}

function safeAlert(alert) {
  return {
    status: safeAlertText(alert.status ?? "unknown"),
    alertname: safeAlertText(alert.labels?.alertname ?? "unknown"),
    severity: safeAlertText(alert.labels?.severity ?? "unknown"),
    evidence_kind: safeAlertText(alert.labels?.evidence_kind ?? "unknown"),
    summary: safeAlertText(alert.annotations?.summary ?? ""),
  };
}

function readJson(request, config) {
  if (!isJsonContentType(request.headers["content-type"])) {
    throw new AlertWebhookRequestError(415, "content type must be application/json", "content_type_unsupported");
  }
  const declaredLength = Number(request.headers["content-length"]);
  if (Number.isFinite(declaredLength) && declaredLength > config.maxBodyBytes) {
    throw new AlertWebhookRequestError(413, "request body exceeds the route limit", "request_body_too_large");
  }
  return new Promise((resolve, reject) => {
    const chunks = [];
    let receivedBytes = 0;
    let settled = false;
    const timer = setTimeout(() => {
      fail(new AlertWebhookRequestError(408, "request body timed out", "request_body_timeout"));
      request.resume();
    }, config.timeoutMs);

    function cleanup() {
      clearTimeout(timer);
      request.off("data", onData);
      request.off("error", onError);
      request.off("end", onEnd);
      request.off("aborted", onAborted);
    }
    function fail(error) {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      reject(error);
    }
    function onData(chunk) {
      if (settled) {
        return;
      }
      receivedBytes += chunk.length;
      if (receivedBytes > config.maxBodyBytes) {
        fail(new AlertWebhookRequestError(413, "request body exceeds the route limit", "request_body_too_large"));
        request.resume();
        return;
      }
      chunks.push(chunk);
    }
    function onEnd() {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      const text = Buffer.concat(chunks).toString("utf8");
      try {
        resolve(text ? JSON.parse(text) : {});
      } catch {
        reject(new AlertWebhookRequestError(400, "request body is not valid JSON", "json_invalid"));
      }
    }
    function onError() {
      fail(new AlertWebhookRequestError(400, "request body could not be read", "request_body_read_failed"));
    }
    function onAborted() {
      fail(new AlertWebhookRequestError(400, "request body was aborted", "request_body_aborted"));
    }

    request.on("data", onData);
    request.on("error", onError);
    request.on("end", onEnd);
    request.on("aborted", onAborted);
  });
}

function sendJson(response, statusCode, body) {
  response.writeHead(statusCode, { "content-type": "application/json" });
  response.end(`${JSON.stringify(redactObject(body))}\n`);
}

function authorizeWebhook(request, config) {
  if (!config.authToken) {
    return { ok: true };
  }
  const authorization = Array.isArray(request.headers.authorization)
    ? request.headers.authorization[0]
    : request.headers.authorization;
  const prefix = "Bearer ";
  if (!authorization?.startsWith(prefix)) {
    return { ok: false, statusCode: 401, error: "alert webhook authentication failed", code: "alert_webhook_auth_failed" };
  }
  const candidate = Buffer.from(authorization.slice(prefix.length), "utf8");
  const expected = config.authToken;
  if (candidate.length !== expected.length || !timingSafeEqual(candidate, expected)) {
    return { ok: false, statusCode: 401, error: "alert webhook authentication failed", code: "alert_webhook_auth_failed" };
  }
  return { ok: true };
}

function normalizeAlertWebhookConfig(env) {
  return {
    maxBodyBytes: boundedInteger(env.HEXSHIELD_ALERT_WEBHOOK_MAX_BODY_BYTES, DEFAULT_MAX_BODY_BYTES, 1024, 1024 * 1024),
    timeoutMs: boundedInteger(env.HEXSHIELD_ALERT_WEBHOOK_JSON_TIMEOUT_MS, DEFAULT_JSON_TIMEOUT_MS, 25, 30_000),
    maxAlertsPerRequest: boundedInteger(env.HEXSHIELD_ALERT_WEBHOOK_MAX_ALERTS_PER_REQUEST, DEFAULT_MAX_ALERTS_PER_REQUEST, 1, 500),
    maxRetainedAlerts: boundedInteger(env.HEXSHIELD_ALERT_WEBHOOK_MAX_RETAINED_ALERTS, DEFAULT_MAX_RETAINED_ALERTS, 1, 5000),
    authToken: resolveOptionalAuthToken(env),
  };
}

function resolveOptionalAuthToken(env) {
  const reference = env.HEXSHIELD_ALERT_WEBHOOK_AUTH_TOKEN_REF;
  if (!reference) {
    return null;
  }
  let token;
  if (reference.startsWith("env:")) {
    const name = reference.slice(4);
    if (!/^[A-Z][A-Z0-9_]{2,127}$/.test(name) || typeof env[name] !== "string") {
      throw new Error("alert webhook environment token reference is unavailable");
    }
    token = env[name];
  } else if (reference.startsWith("file:")) {
    const path = reference.slice(5);
    if (!path.startsWith("/")) {
      throw new Error("alert webhook file token reference must be absolute");
    }
    token = readFileSync(path, "utf8").trim();
  } else {
    throw new Error("alert webhook token must use an env: or file: reference");
  }
  if (Buffer.byteLength(token, "utf8") < 32) {
    throw new Error("alert webhook token must be at least 32 bytes");
  }
  return Buffer.from(token, "utf8");
}

function boundedInteger(value, fallback, minimum, maximum) {
  const parsed = Number(value ?? fallback);
  if (!Number.isInteger(parsed) || parsed < minimum || parsed > maximum) {
    return fallback;
  }
  return parsed;
}

function boundedText(value) {
  return String(value).slice(0, MAX_TEXT_LENGTH);
}

function safeAlertText(value) {
  return boundedText(redactSensitive(value));
}

function pruneRetainedAlerts(received, maxRetainedAlerts) {
  if (received.length > maxRetainedAlerts) {
    received.splice(0, received.length - maxRetainedAlerts);
  }
}

function recordRejectedAlert(rejected, config, request, result) {
  rejected.push({
    method: boundedText(request.method ?? "UNKNOWN"),
    status_code: result.statusCode,
    code: boundedText(result.code ?? "alert_webhook_rejected"),
    recorded_at: new Date().toISOString(),
  });
  pruneRetainedAlerts(rejected, config.maxRetainedAlerts);
}

function isJsonContentType(value) {
  return typeof value === "string" && value.toLowerCase().split(";")[0].trim() === "application/json";
}

class AlertWebhookRequestError extends Error {
  constructor(statusCode, publicMessage, code) {
    super(publicMessage);
    this.statusCode = statusCode;
    this.publicMessage = publicMessage;
    this.code = code;
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const server = createServer();
  server.listen(port, "0.0.0.0", () => {
    process.stdout.write(JSON.stringify({ service: "hexshield-alert-webhook", port }) + "\n");
  });
}
