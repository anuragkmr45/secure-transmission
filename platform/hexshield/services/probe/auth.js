import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";

const DEFAULT_PROBE_ID = "hexshield-independent-probe";
const DEFAULT_MAX_CLOCK_SKEW_SECONDS = 300;
const MIN_SECRET_BYTES = 32;

export async function loadProbeAuthConfig(env = process.env) {
  const secretRef = env.HEXSHIELD_PROBE_AUTH_SECRET_REF;
  const probeId = env.HEXSHIELD_PROBE_ID ?? DEFAULT_PROBE_ID;
  const maxClockSkewSeconds = boundedInteger(
    env.HEXSHIELD_PROBE_AUTH_MAX_CLOCK_SKEW_SECONDS,
    DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    30,
    900,
  );

  if (!secretRef) {
    return {
      configured: false,
      probe_id: probeId,
      max_clock_skew_seconds: maxClockSkewSeconds,
    };
  }
  if (!isSafeProbeId(probeId)) {
    throw new Error("HEXSHIELD_PROBE_ID is invalid");
  }

  const secret = await resolveSecretReference(secretRef, env);
  if (secret.length < MIN_SECRET_BYTES) {
    throw new Error("probe authentication secret must be at least 32 bytes");
  }

  return {
    configured: true,
    probe_id: probeId,
    secret,
    secret_ref_type: secretRef.split(":", 1)[0],
    max_clock_skew_seconds: maxClockSkewSeconds,
  };
}

export function createProbeAuthHeaders({
  config,
  method,
  path,
  body = Buffer.alloc(0),
  correlationId,
  timestamp = new Date(),
}) {
  if (!config?.configured || !Buffer.isBuffer(config.secret)) {
    throw new Error("probe authentication is not configured");
  }
  if (!isSafeCorrelationId(correlationId)) {
    throw new Error("probe correlation id is invalid");
  }

  const timestampValue = timestamp.toISOString();
  const requestDigest = digestBody(body);
  const canonical = canonicalRequest({
    probeId: config.probe_id,
    method,
    path,
    correlationId,
    timestamp: timestampValue,
    requestDigest,
  });
  const signature = createHmac("sha256", config.secret).update(canonical).digest("base64url");
  return {
    "x-hexshield-probe-id": config.probe_id,
    "x-hexshield-probe-timestamp": timestampValue,
    "x-hexshield-probe-signature": signature,
    "x-correlation-id": correlationId,
  };
}

export function verifyProbeRequest({
  config,
  method,
  path,
  body = Buffer.alloc(0),
  headers = {},
  now = new Date(),
}) {
  if (!config?.configured || !Buffer.isBuffer(config.secret)) {
    return { ok: false, statusCode: 503, error: "probe ingestion is not configured" };
  }

  const probeId = firstHeader(headers["x-hexshield-probe-id"]);
  const timestamp = firstHeader(headers["x-hexshield-probe-timestamp"]);
  const signature = firstHeader(headers["x-hexshield-probe-signature"]);
  const correlationId = firstHeader(headers["x-correlation-id"]);
  if (probeId !== config.probe_id || !timestamp || !signature || !isSafeCorrelationId(correlationId)) {
    return { ok: false, statusCode: 401, error: "probe authentication failed" };
  }

  const observedAt = new Date(timestamp);
  const skewMilliseconds = Math.abs(now.getTime() - observedAt.getTime());
  if (!Number.isFinite(observedAt.getTime()) || skewMilliseconds > config.max_clock_skew_seconds * 1000) {
    return { ok: false, statusCode: 401, error: "probe authentication failed" };
  }

  const requestDigest = digestBody(body);
  const canonical = canonicalRequest({
    probeId,
    method,
    path,
    correlationId,
    timestamp,
    requestDigest,
  });
  const expected = createHmac("sha256", config.secret).update(canonical).digest();
  let received;
  try {
    received = Buffer.from(signature, "base64url");
  } catch {
    return { ok: false, statusCode: 401, error: "probe authentication failed" };
  }
  if (received.length !== expected.length || !timingSafeEqual(received, expected)) {
    return { ok: false, statusCode: 401, error: "probe authentication failed" };
  }

  return {
    ok: true,
    probe_id: probeId,
    correlation_id: correlationId,
    observed_at: observedAt.toISOString(),
    request_digest: createHash("sha256").update(canonical).digest("hex"),
  };
}

async function resolveSecretReference(reference, env) {
  if (reference.startsWith("env:")) {
    const name = reference.slice(4);
    if (!/^[A-Z][A-Z0-9_]{2,127}$/.test(name) || typeof env[name] !== "string") {
      throw new Error("probe authentication environment secret reference is unavailable");
    }
    return Buffer.from(env[name], "utf8");
  }
  if (reference.startsWith("file:")) {
    const path = reference.slice(5);
    if (!path.startsWith("/")) {
      throw new Error("probe authentication file secret reference must be absolute");
    }
    const material = await readFile(path);
    return Buffer.from(material.toString("utf8").trim(), "utf8");
  }
  throw new Error("probe authentication secret must use an env: or file: reference");
}

function canonicalRequest({ probeId, method, path, correlationId, timestamp, requestDigest }) {
  return [
    "HEXSHIELD_PROBE_V1",
    probeId,
    String(method).toUpperCase(),
    path,
    correlationId,
    timestamp,
    requestDigest,
  ].join("\n");
}

function digestBody(body) {
  return createHash("sha256").update(body).digest("hex");
}

function firstHeader(value) {
  return Array.isArray(value) ? value[0] : value;
}

function isSafeCorrelationId(value) {
  return typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9:._-]{7,127}$/.test(value);
}

function isSafeProbeId(value) {
  return typeof value === "string" && /^[a-z0-9][a-z0-9._-]{2,63}$/.test(value);
}

function boundedInteger(value, fallback, minimum, maximum) {
  const parsed = Number(value ?? fallback);
  return Number.isInteger(parsed) && parsed >= minimum && parsed <= maximum ? parsed : fallback;
}
