import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";

const DEFAULT_TIMEOUT_MS = 500;
const MAX_TIMEOUT_MS = 5000;
const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024;
const MAX_RESPONSE_BYTES = 128 * 1024;

export async function createWorkloadStateRuntime(env = process.env) {
  const mode = String(env.HEXSHIELD_WORKLOAD_STATE_MODE ?? "disabled").trim().toLowerCase();
  if (!["disabled", "http"].includes(mode)) {
    throw new Error("unsupported workload state mode");
  }
  if (mode === "disabled") {
    return { mode, checker: null, configured: false };
  }
  const config = normalizeWorkloadStateConfig(env);
  if (!config.ok) {
    throw new Error(config.error);
  }
  const tls = config.url.protocol === "https:"
    ? {
        ca: await readRequiredFile(config.ca_cert_file, "workload-state CA certificate file"),
        cert: await readRequiredFile(config.client_cert_file, "workload-state client certificate file"),
        key: await readRequiredFile(config.client_key_file, "workload-state client key file"),
      }
    : {};
  return {
    mode,
    configured: true,
    public_config: publicWorkloadStateConfig(config),
    checker: createHttpWorkloadStateChecker({ config, tls }),
  };
}

export function normalizeWorkloadStateConfig(env = process.env) {
  const rawUrl = String(env.HEXSHIELD_WORKLOAD_STATE_URL ?? "").trim();
  if (!rawUrl) {
    return { ok: false, error: "workload-state URL is required" };
  }
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    return { ok: false, error: "workload-state URL is invalid" };
  }
  if (url.username || url.password) {
    return { ok: false, error: "workload-state URL must not include credentials" };
  }
  if (url.search || url.hash) {
    return { ok: false, error: "workload-state URL must not include query or fragment" };
  }
  if (!url.pathname || url.pathname === "/") {
    return { ok: false, error: "workload-state path is required" };
  }
  const allowHttpForLab = String(env.HEXSHIELD_WORKLOAD_STATE_ALLOW_HTTP_FOR_LAB ?? "false").toLowerCase() === "true";
  if (url.protocol !== "https:") {
    if (!(allowHttpForLab && isLoopback(url.hostname))) {
      return { ok: false, error: "workload-state URL must use HTTPS outside explicit loopback lab mode" };
    }
  }
  const caCertFile = normalizePath(env.HEXSHIELD_WORKLOAD_STATE_CA_CERT_FILE);
  const clientCertFile = normalizePath(env.HEXSHIELD_WORKLOAD_STATE_CLIENT_CERT_FILE);
  const clientKeyFile = normalizePath(env.HEXSHIELD_WORKLOAD_STATE_CLIENT_KEY_FILE);
  if (url.protocol === "https:" && (!caCertFile || !clientCertFile || !clientKeyFile)) {
    return { ok: false, error: "workload-state HTTPS mode requires mTLS files" };
  }
  const timeoutMs = boundedInteger(env.HEXSHIELD_WORKLOAD_STATE_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, 1, MAX_TIMEOUT_MS);
  if (!timeoutMs) {
    return { ok: false, error: "HEXSHIELD_WORKLOAD_STATE_TIMEOUT_MS must be an integer from 1 to 5000" };
  }
  const maxResponseBytes = boundedInteger(
    env.HEXSHIELD_WORKLOAD_STATE_MAX_RESPONSE_BYTES,
    DEFAULT_MAX_RESPONSE_BYTES,
    512,
    MAX_RESPONSE_BYTES,
  );
  if (!maxResponseBytes) {
    return { ok: false, error: "HEXSHIELD_WORKLOAD_STATE_MAX_RESPONSE_BYTES must be an integer from 512 to 131072" };
  }
  return {
    ok: true,
    url,
    ca_cert_file: caCertFile,
    client_cert_file: clientCertFile,
    client_key_file: clientKeyFile,
    timeout_ms: timeoutMs,
    max_response_bytes: maxResponseBytes,
    mtls_required: url.protocol === "https:",
  };
}

export function createHttpWorkloadStateChecker({ config, tls = {} }) {
  return async function checkHttpWorkloadState(session = {}) {
    const workloadIdentity = safeWorkloadIdentity(session.access_scope?.workload_identity);
    if (!workloadIdentity) {
      return { ok: false, workload_status: "missing_workload_identity" };
    }
    const response = await requestWorkloadState({
      config,
      tls,
      input: {
        workload_identity: workloadIdentity,
        session_id_hash: safeHash(session.id),
        oidc_subject_hash: safeHash(session.oidc_subject),
        user_id_hash: safeHash(session.user_id),
        device_id_hash: safeHash(session.device_id),
      },
    });
    if (response.statusCode === 404) {
      return { ok: true, workload_status: "unknown_workload", authorized: false };
    }
    if (!response.ok) {
      return { ok: false, workload_status: "unknown" };
    }
    const body = response.json;
    if (!isPlainObject(body)) {
      return { ok: false, workload_status: "malformed_response" };
    }
    const rawStatus = body.status ?? body.workload_status;
    const rawAuthorized = body.authorized === undefined ? body.allowed : body.authorized;
    if (typeof rawStatus !== "string" || typeof rawAuthorized !== "boolean") {
      return { ok: false, workload_status: "incomplete_response" };
    }
    return {
      ok: true,
      workload_status: safeStatus(rawStatus),
      authorized: rawAuthorized,
      workload_revoked: body.revoked === true || body.workload_revoked === true,
    };
  };
}

async function requestWorkloadState({ config, tls, input }) {
  const payload = Buffer.from(JSON.stringify({ input: sanitizeInput(input) }));
  if (payload.length > 8192) {
    return { ok: false, reason: "request_too_large" };
  }
  return new Promise((resolve) => {
    const transport = config.url.protocol === "https:" ? https : http;
    let settled = false;
    const finish = (result) => {
      if (!settled) {
        settled = true;
        resolve(result);
      }
    };
    const request = transport.request({
      method: "POST",
      protocol: config.url.protocol,
      hostname: config.url.hostname,
      port: config.url.port,
      path: `${config.url.pathname}${config.url.search}`,
      ca: tls.ca,
      cert: tls.cert,
      key: tls.key,
      rejectUnauthorized: config.url.protocol === "https:",
      timeout: config.timeout_ms,
      headers: {
        accept: "application/json",
        "content-type": "application/json",
        "content-length": payload.length,
      },
    }, async (response) => {
      const chunks = [];
      let size = 0;
      for await (const chunk of response) {
        size += chunk.length;
        if (size > config.max_response_bytes) {
          response.destroy();
          return finish({ ok: false, statusCode: response.statusCode, reason: "response_oversize" });
        }
        chunks.push(chunk);
      }
      if (response.statusCode < 200 || response.statusCode >= 300) {
        return finish({ ok: false, statusCode: response.statusCode, reason: "response_unavailable" });
      }
      try {
        return finish({ ok: true, statusCode: response.statusCode, json: JSON.parse(Buffer.concat(chunks).toString("utf8")) });
      } catch {
        return finish({ ok: false, statusCode: response.statusCode, reason: "response_malformed" });
      }
    });
    request.on("timeout", () => {
      request.destroy();
      finish({ ok: false, reason: "request_timeout" });
    });
    request.on("error", () => finish({ ok: false, reason: "request_failed" }));
    request.write(payload);
    request.end();
  });
}

function sanitizeInput(input = {}) {
  return {
    workload_identity: safeWorkloadIdentity(input.workload_identity),
    session_id_hash: safeHash(input.session_id_hash),
    oidc_subject_hash: safeHash(input.oidc_subject_hash),
    user_id_hash: safeHash(input.user_id_hash),
    device_id_hash: safeHash(input.device_id_hash),
  };
}

function publicWorkloadStateConfig(config) {
  return {
    endpoint: `${config.url.origin}${config.url.pathname}`,
    timeout_ms: config.timeout_ms,
    max_response_bytes: config.max_response_bytes,
    mtls_required: config.mtls_required,
  };
}

async function readRequiredFile(path, label) {
  try {
    return await readFile(path);
  } catch {
    throw new Error(`${label} is unreadable`);
  }
}

function safeWorkloadIdentity(value) {
  const text = String(value ?? "").trim();
  if (!text || text.length > 240 || /[\s"'<>\\]/.test(text)) {
    return null;
  }
  if (text.startsWith("spiffe://")) {
    try {
      const url = new URL(text);
      return url.protocol === "spiffe:" && url.hostname && url.pathname.length > 1 ? text : null;
    } catch {
      return null;
    }
  }
  return /^[A-Za-z0-9._:@/-]{1,240}$/.test(text) ? text : null;
}

function safeHash(value) {
  const text = String(value ?? "").trim();
  if (!text) {
    return null;
  }
  if (/^[a-f0-9]{64}$/i.test(text)) {
    return text.toLowerCase();
  }
  return createHash("sha256").update(text).digest("hex");
}

function safeStatus(value) {
  const text = String(value ?? "unknown").trim().toLowerCase();
  const normalized = text.replaceAll(/[^a-z0-9_-]+/g, "_").replaceAll(/^_+|_+$/g, "").slice(0, 48);
  return normalized || "unknown";
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function normalizePath(value) {
  const path = String(value ?? "").trim();
  return path || null;
}

function boundedInteger(value, defaultValue, minimum, maximum) {
  if (value === undefined || value === null || value === "") {
    return defaultValue;
  }
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed >= minimum && parsed <= maximum ? parsed : null;
}

function isLoopback(hostname) {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1";
}
