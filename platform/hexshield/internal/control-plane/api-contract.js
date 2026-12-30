import { normalizePublicIdempotencyKey } from "./idempotency.js";

export function errorBody(code, message, extra = {}) {
  return { error: message, code, ...extra };
}

export function validateObjectFields(input, allowedFields) {
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, error: "request body must be a JSON object", code: "request_body_object_required" };
  }
  const allowed = new Set(allowedFields);
  const unknown = Object.keys(input).filter((field) => !allowed.has(field));
  if (unknown.length > 0) {
    return {
      ok: false,
      error: `request contains unsupported field${unknown.length === 1 ? "" : "s"}`,
      code: "unknown_request_field",
      field_count: unknown.length,
    };
  }
  return { ok: true };
}

export function requireIdempotencyKey(headers = {}) {
  return normalizePublicIdempotencyKey(headers["idempotency-key"]);
}
