import { readFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";

const DEFAULT_TIMEOUT_MS = 500;
const MAX_TIMEOUT_MS = 5000;
const DEFAULT_MAX_RESPONSE_BYTES = 8192;
const MAX_RESPONSE_BYTES = 65536;
const MAX_OPA_DECISION_ENDPOINTS = 5;
const RETRYABLE_DECISION_REASONS = new Set([
  "OPA_DECISION_TIMEOUT",
  "OPA_DECISION_UNAVAILABLE",
]);

export async function createExternalOpaDecisionStore(env = process.env) {
  const config = normalizeExternalOpaConfig(env);
  if (!config.ok) {
    throw new Error(config.error);
  }
  const tls = {
    ca: await readRequiredFile(config.ca_cert_file, "OPA CA certificate file"),
    cert: await readRequiredFile(config.client_cert_file, "OPA client certificate file"),
    key: await readRequiredFile(config.client_key_file, "OPA client key file"),
  };
  return {
    mode: "opa",
    config: publicExternalOpaConfig(config),
    async evaluate(input = {}) {
      const decision = await requestOpaDecision({ config, tls, input });
      return normalizeOpaDecision(decision, config);
    },
    state() {
      return {
        active: null,
        last_known_good: null,
        high_watermark: null,
        history: [],
        external_decision: publicExternalOpaConfig(config),
      };
    },
  };
}

export function normalizeExternalOpaConfig(env = process.env) {
  const urls = normalizeDecisionUrls(env);
  if (!urls.ok) {
    return urls;
  }
  if (urls.values.length === 0) {
    return { ok: false, error: "external OPA decision URL is required" };
  }
  if (urls.values.length > MAX_OPA_DECISION_ENDPOINTS) {
    return { ok: false, error: "external OPA decision URL count exceeds the maximum" };
  }
  const caCertFile = normalizePath(env.HEXSHIELD_OPA_CA_CERT_FILE);
  const clientCertFile = normalizePath(env.HEXSHIELD_OPA_CLIENT_CERT_FILE);
  const clientKeyFile = normalizePath(env.HEXSHIELD_OPA_CLIENT_KEY_FILE);
  if (!caCertFile || !clientCertFile || !clientKeyFile) {
    return { ok: false, error: "external OPA mTLS files are required" };
  }
  const timeoutMs = boundedInteger(env.HEXSHIELD_OPA_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, 1, MAX_TIMEOUT_MS);
  const maxResponseBytes = boundedInteger(
    env.HEXSHIELD_OPA_MAX_RESPONSE_BYTES,
    DEFAULT_MAX_RESPONSE_BYTES,
    256,
    MAX_RESPONSE_BYTES,
  );
  return {
    ok: true,
    url: urls.values[0],
    urls: urls.values,
    ca_cert_file: caCertFile,
    client_cert_file: clientCertFile,
    client_key_file: clientKeyFile,
    timeout_ms: timeoutMs,
    max_response_bytes: maxResponseBytes,
  };
}

async function requestOpaDecision({ config, tls, input }) {
  const body = Buffer.from(JSON.stringify({ input: sanitizeDecisionInput(input) }));
  if (body.length > 32768) {
    return deny("OPA_DECISION_INPUT_TOO_LARGE");
  }
  let lastRetryableDecision = null;
  for (const [index, url] of config.urls.entries()) {
    const decision = await requestSingleOpaDecision({ config, url, endpointIndex: index, tls, body });
    if (!isRetryableDecision(decision) || index === config.urls.length - 1) {
      return decision;
    }
    lastRetryableDecision = decision;
  }
  return lastRetryableDecision ?? deny("OPA_DECISION_UNAVAILABLE", config);
}

async function requestSingleOpaDecision({ config, url, endpointIndex, tls, body }) {
  return new Promise((resolve) => {
    const transport = url.protocol === "https:" ? https : http;
    let settled = false;
    const finish = (decision) => {
      if (!settled) {
        settled = true;
        resolve(decision);
      }
    };
    const request = transport.request({
      method: "POST",
      protocol: url.protocol,
      hostname: url.hostname,
      port: url.port,
      path: `${url.pathname}${url.search}`,
      ca: tls.ca,
      cert: tls.cert,
      key: tls.key,
      rejectUnauthorized: true,
      timeout: config.timeout_ms,
      headers: {
        accept: "application/json",
        "content-type": "application/json",
        "content-length": body.length,
      },
    }, async (response) => {
      const chunks = [];
      let size = 0;
      for await (const chunk of response) {
        size += chunk.length;
        if (size > config.max_response_bytes) {
          response.destroy();
          return finish(deny("OPA_DECISION_OVERSIZE", config, {}, endpointIndex));
        }
        chunks.push(chunk);
      }
      if (response.statusCode < 200 || response.statusCode >= 300) {
        return finish(deny("OPA_DECISION_UNAVAILABLE", config, {}, endpointIndex));
      }
      const parsed = safeJson(Buffer.concat(chunks).toString("utf8"));
      return finish(parsed.ok ? parsed.value : deny("OPA_DECISION_MALFORMED", config, {}, endpointIndex));
    });
    request.on("timeout", () => {
      request.destroy();
      finish(deny("OPA_DECISION_TIMEOUT", config, {}, endpointIndex));
    });
    request.on("error", () => finish(deny("OPA_DECISION_UNAVAILABLE", config, {}, endpointIndex)));
    request.write(body);
    request.end();
  });
}

function normalizeOpaDecision(payload, config) {
  if (payload?.allow === false && payload?.reason) {
    return deny(safeIdentifier(payload.reason) ?? "OPA_DECISION_DENY", config, payload);
  }
  const result = payload?.result;
  if (result === undefined || result === null) {
    return deny("OPA_DECISION_UNDEFINED", config);
  }
  if (result === true) {
    return deny("OPA_DECISION_INCOMPLETE", config);
  }
  if (result === false) {
    return deny("OPA_DECISION_DENY", config);
  }
  if (typeof result === "object") {
    if (result.allow === true) {
      if (!isCompleteAllowDecision(result)) {
        return deny("OPA_DECISION_INCOMPLETE", config, result);
      }
      return allow(config, result);
    }
    if (result.allow === false) {
      return deny("OPA_DECISION_DENY", config, result);
    }
  }
  return deny("OPA_DECISION_MALFORMED", config);
}

function allow(config, result = {}) {
  return {
    allow: true,
    reason: safeIdentifier(result.reason) ?? "OPA_DECISION_AUTHORIZED",
    policy_digest: safeHex(result.policy_digest),
    bundle_version: safeIdentifier(result.bundle_version),
    last_known_good_digest: null,
    external_decision: publicExternalOpaConfig(config),
  };
}

function isCompleteAllowDecision(result = {}) {
  return result.allow === true &&
    safeIdentifier(result.reason) &&
    safeHex(result.policy_digest) &&
    safeIdentifier(result.bundle_version);
}

function deny(reason, config = null, result = {}) {
  return {
    allow: false,
    reason,
    policy_digest: safeHex(result.policy_digest),
    bundle_version: safeIdentifier(result.bundle_version),
    last_known_good_digest: null,
    external_decision: config ? publicExternalOpaConfig(config) : null,
  };
}

function isRetryableDecision(decision) {
  return decision?.allow === false && RETRYABLE_DECISION_REASONS.has(decision.reason);
}

function sanitizeDecisionInput(input = {}) {
  return {
    roles: normalizeStringList(input.roles),
    effective_roles: normalizeStringList(input.effective_roles),
    mfa_level: safeIdentifier(input.mfa_level),
    device_managed: input.device_managed === true,
    device_revoked: input.device_revoked === true,
    workload_identity: safeWorkloadIdentity(input.workload_identity),
    action: safeIdentifier(input.action),
    method: safeIdentifier(input.method),
    route: safeRoute(input.route),
    resource_type: safeIdentifier(input.resource_type),
    resource_id: safeIdentifier(input.resource_id),
    resource: safeResource(input.resource),
  };
}

function publicExternalOpaConfig(config) {
  const endpoints = Array.isArray(config.urls) && config.urls.length > 0 ? config.urls : [config.url];
  return {
    endpoint: `${config.url.origin}${config.url.pathname}`,
    endpoints: endpoints.map((url) => `${url.origin}${url.pathname}`),
    endpoint_count: endpoints.length,
    timeout_ms: config.timeout_ms,
    max_response_bytes: config.max_response_bytes,
    mtls_required: true,
  };
}

function normalizeDecisionUrls(env) {
  const rawUrls = String(env.HEXSHIELD_OPA_DECISION_URLS ?? "").trim();
  const rawUrl = String(env.HEXSHIELD_OPA_DECISION_URL ?? "").trim();
  const entries = rawUrls
    ? rawUrls.split(",").map((entry) => entry.trim()).filter(Boolean)
    : (rawUrl ? [rawUrl] : []);
  const values = [];
  for (const entry of entries) {
    const normalized = normalizeDecisionUrl(entry);
    if (!normalized.ok) {
      return normalized;
    }
    values.push(normalized.url);
  }
  return { ok: true, values };
}

function normalizeDecisionUrl(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    return { ok: false, error: "external OPA decision URL is invalid" };
  }
  if (url.protocol !== "https:") {
    return { ok: false, error: "external OPA decision URL must use HTTPS" };
  }
  if (url.username || url.password) {
    return { ok: false, error: "external OPA decision URL must not include credentials" };
  }
  if (url.search || url.hash) {
    return { ok: false, error: "external OPA decision URL must not include query or fragment" };
  }
  if (!url.pathname || url.pathname === "/") {
    return { ok: false, error: "external OPA decision path is required" };
  }
  return { ok: true, url };
}

async function readRequiredFile(path, label) {
  try {
    return await readFile(path);
  } catch {
    throw new Error(`${label} is unreadable`);
  }
}

function safeJson(value) {
  try {
    return { ok: true, value: JSON.parse(value) };
  } catch {
    return { ok: false };
  }
}

function boundedInteger(value, fallback, min, max) {
  const parsed = Number(value ?? fallback);
  if (!Number.isInteger(parsed)) {
    return fallback;
  }
  return Math.max(min, Math.min(parsed, max));
}

function normalizePath(value) {
  const path = String(value ?? "").trim();
  return path || null;
}

function normalizeStringList(value) {
  return Array.isArray(value)
    ? value.map((entry) => safeIdentifier(entry)).filter(Boolean).slice(0, 32)
    : [];
}

function safeIdentifier(value) {
  const text = String(value ?? "").trim();
  return /^[A-Za-z0-9._:@/-]{1,160}$/.test(text) ? text : null;
}

function safeRoute(value) {
  const text = String(value ?? "").trim();
  return text.startsWith("/") && text.length <= 512 && !/[\u0000-\u001f]/.test(text) ? text : null;
}

function safeResource(value) {
  const text = String(value ?? "").trim();
  return text.length > 0 && text.length <= 512 && !/[\u0000-\u001f]/.test(text) ? text : null;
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

function safeHex(value) {
  const text = String(value ?? "").trim();
  return /^[a-f0-9]{64}$/i.test(text) ? text.toLowerCase() : null;
}
