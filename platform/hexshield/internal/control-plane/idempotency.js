import { requestHash } from "./db.js";

const PUBLIC_IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
const SENSITIVE_IDEMPOTENCY_PATTERN = /(authorization|bearer|client[_ -]?secret|password|private[_ -]?key|raw[_ -]?dns01|secret|token|cookie)/i;
const PUBLIC_CORRELATION_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;

export function normalizePublicIdempotencyKey(value, { label = "Idempotency-Key" } = {}) {
  const normalized = typeof value === "string" ? value.trim() : "";
  if (!normalized) {
    return { ok: false, error: `${label} is required`, code: "idempotency_key_required" };
  }
  if (!PUBLIC_IDEMPOTENCY_KEY_PATTERN.test(normalized)) {
    return {
      ok: false,
      error: `${label} must be 1-128 characters using letters, numbers, dot, underscore, colon, or hyphen`,
      code: "idempotency_key_invalid",
    };
  }
  if (SENSITIVE_IDEMPOTENCY_PATTERN.test(normalized)) {
    return { ok: false, error: `${label} must not contain sensitive material`, code: "idempotency_key_sensitive" };
  }
  return { ok: true, value: normalized };
}

export function scopedIdempotencyStorageKey(idempotencyKey, { actor = "api", action, resource }) {
  return requestHash({
    idempotency_key: String(idempotencyKey),
    actor: String(actor),
    action: String(action),
    resource: String(resource),
  });
}

export function normalizePublicCorrelationId(value, fallbackFactory) {
  const normalized = typeof value === "string" ? value.trim() : "";
  if (normalized && PUBLIC_CORRELATION_ID_PATTERN.test(normalized) && !SENSITIVE_IDEMPOTENCY_PATTERN.test(normalized)) {
    return normalized;
  }
  return fallbackFactory();
}

export async function recordIdempotencyConflict(pool, {
  actor = "api",
  correlationId = null,
  applicationId = null,
  action,
  resource,
  generation = null,
} = {}) {
  const client = typeof pool.query === "function" ? pool : await pool.connect();
  try {
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('application.idempotency_conflict', $1, $2, $3, $4)`,
      [
        actor,
        correlationId,
        applicationId,
        {
          outcome: "conflict",
          code: "idempotency_key_conflict",
          reason: "IDEMPOTENCY_KEY_CONFLICT",
          action,
          resource,
          generation,
        },
      ],
    );
  } catch (error) {
    const failure = new Error("idempotency conflict audit persistence failed");
    failure.code = "idempotency_conflict_audit_persistence_failed";
    failure.statusCode = 503;
    failure.cause = error;
    throw failure;
  } finally {
    if (client !== pool) {
      client.release?.();
    }
  }
}
