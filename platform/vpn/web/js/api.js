export const API_BASE = "/api/v1";

export const ENDPOINTS = Object.freeze({
  dashboard: "/dashboard",
  applications: "/applications",
  devices: "/devices",
  identities: "/identities",
  policies: "/policies",
  gateways: "/tunnel/gateways",
  connections: "/tunnel/sessions",
  "change-requests": "/change-requests",
  audit: "/audit-events",
});

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_DOWNLOAD_TIMEOUT_MS = 5 * 60_000;
const MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024;
const MAX_AUDIT_EXPORT_BYTES = 64 * 1024 * 1024;
const MAX_ERROR_MESSAGE_LENGTH = 500;
const MAX_ERROR_CODE_LENGTH = 100;
const MAX_REQUEST_ID_LENGTH = 200;
const MAX_DETAIL_STRING_LENGTH = 1_000;
const MAX_DETAIL_ITEMS = 50;
const MAX_DETAIL_DEPTH = 4;
const MAX_DETAIL_NODES = 250;

function boundedText(value, maxLength) {
  if (typeof value !== "string") return "";
  return value.trim().slice(0, maxLength);
}

function normalizeErrorCode(value) {
  const code = boundedText(value, MAX_ERROR_CODE_LENGTH);
  return /^[A-Za-z0-9][A-Za-z0-9._:-]*$/.test(code) ? code : "request_failed";
}

function normalizeErrorDetails(value) {
  if (value === undefined || value === null) return null;
  const budget = { nodes: 0 };

  function visit(current, depth) {
    if (budget.nodes >= MAX_DETAIL_NODES) return "[truncated]";
    budget.nodes += 1;

    if (current === null || typeof current === "boolean") return current;
    if (typeof current === "string") return current.slice(0, MAX_DETAIL_STRING_LENGTH);
    if (typeof current === "number") return Number.isFinite(current) ? current : null;
    if (typeof current !== "object") return String(current).slice(0, MAX_DETAIL_STRING_LENGTH);
    if (depth >= MAX_DETAIL_DEPTH) return "[truncated]";

    if (Array.isArray(current)) {
      return current.slice(0, MAX_DETAIL_ITEMS).map((item) => visit(item, depth + 1));
    }

    const result = {};
    for (const [rawKey, item] of Object.entries(current).slice(0, MAX_DETAIL_ITEMS)) {
      if (["__proto__", "constructor", "prototype"].includes(rawKey)) continue;
      const key = rawKey.slice(0, 100);
      if (!key) continue;
      result[key] = visit(item, depth + 1);
    }
    return result;
  }

  return visit(value, 0);
}

function nestedError(payload) {
  return payload?.error && typeof payload.error === "object" && !Array.isArray(payload.error)
    ? payload.error
    : null;
}

export class ApiError extends Error {
  constructor(message, options = {}) {
    super(boundedText(message, MAX_ERROR_MESSAGE_LENGTH) || "The request failed.");
    this.name = "ApiError";
    this.status = options.status ?? 0;
    this.code = normalizeErrorCode(options.code);
    this.details = normalizeErrorDetails(options.details);
    this.requestId = boundedText(options.requestId, MAX_REQUEST_ID_LENGTH) || null;
    this.cause = options.cause;
  }
}

export function userFacingApiError(error, fallback = "An unexpected local error occurred. Try again or contact platform operations.") {
  if (!(error instanceof ApiError)) return fallback;
  const reference = error.requestId ? ` Support reference: ${error.requestId}.` : "";
  return `${error.message}${reference}`;
}

function assertRelativeApiPath(path) {
  if (typeof path !== "string" || !path.startsWith("/") || path.startsWith("//")) {
    throw new TypeError("API path must be a same-origin absolute path");
  }
  if (path.includes("://") || path.includes("\\")) {
    throw new TypeError("API path contains an unsafe segment");
  }
}

function normalizedHeaders(input) {
  const headers = new Headers(input ?? {});
  if (!headers.has("Accept")) {
    headers.set("Accept", "application/json");
  }
  return headers;
}

function csrfFromPayload(payload) {
  if (!payload || typeof payload !== "object") return "";
  const value = payload.csrf_token ?? payload.csrfToken ?? payload.csrf;
  return typeof value === "string" ? value : "";
}

function responseMessage(status, payload) {
  if (payload && typeof payload === "object") {
    const nested = nestedError(payload);
    for (const source of [nested, payload].filter(Boolean)) {
      for (const key of ["message", "detail", "title"]) {
        const message = boundedText(source[key], MAX_ERROR_MESSAGE_LENGTH);
        if (message) return message;
      }
    }
    const stringError = boundedText(payload.error, MAX_ERROR_MESSAGE_LENGTH);
    if (stringError) return stringError;
  }

  const defaults = {
    400: "The request was not accepted. Check the supplied values.",
    401: "Your session is missing or has expired.",
    403: "You are not authorized to perform this action.",
    404: "The requested record was not found.",
    409: "The request conflicts with the current record state.",
    422: "One or more values failed validation.",
    429: "Too many requests. Wait briefly and try again.",
    500: "The service could not complete the request.",
    502: "A required internal service is unavailable.",
    503: "The service is temporarily unavailable.",
  };
  return defaults[status] ?? `The request failed with status ${status}.`;
}

async function parseResponse(response) {
  if (response.status === 204 || response.status === 205) return null;

  const contentType = response.headers.get("content-type")?.toLowerCase() ?? "";
  if (contentType.includes("application/json") || contentType.includes("application/problem+json")) {
    try {
      return await response.json();
    } catch {
      return null;
    }
  }

  try {
    await response.text();
    return null;
  } catch {
    return null;
  }
}

function errorCode(payload) {
  return normalizeErrorCode(nestedError(payload)?.code ?? payload?.code);
}

function errorDetails(payload) {
  const nested = nestedError(payload);
  return normalizeErrorDetails(nested?.details ?? payload?.details ?? payload?.errors);
}

export function normalizeCollection(payload, requested = {}) {
  const items = Array.isArray(payload)
    ? payload
    : Array.isArray(payload?.items)
      ? payload.items
      : Array.isArray(payload?.data)
        ? payload.data
        : [];

  const totalCandidate = payload && !Array.isArray(payload)
    ? payload.total ?? payload.total_count ?? payload.count
    : items.length;
  const pageCandidate = payload && !Array.isArray(payload) ? payload.page : requested.page;
  const pageSizeCandidate = payload && !Array.isArray(payload)
    ? payload.page_size ?? payload.pageSize
    : requested.page_size;

  const total = Number.isFinite(Number(totalCandidate)) ? Number(totalCandidate) : items.length;
  const page = Math.max(1, Number(pageCandidate) || 1);
  const pageSize = Math.max(1, Number(pageSizeCandidate) || Math.max(items.length, 1));

  return { items, total, page, page_size: pageSize };
}

export function buildQuery(params = {}) {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    if (Array.isArray(value)) {
      for (const item of value) query.append(key, String(item));
    } else {
      query.set(key, String(value));
    }
  }
  const encoded = query.toString();
  return encoded ? `?${encoded}` : "";
}

function auditExportFilter(value, label, maxLength) {
  if (value === undefined || value === null || value === "") return "";
  if (typeof value !== "string") throw new TypeError(`${label} export filter must be text`);
  const normalized = value.trim();
  if (!normalized) return "";
  if (normalized.length > maxLength || /[\u0000-\u001f\u007f]/u.test(normalized)) {
    throw new RangeError(`${label} export filter is not safe to send`);
  }
  return normalized;
}

export function auditExportPath(filters = {}) {
  if (filters.status !== undefined && filters.status !== null && String(filters.status).trim()) {
    throw new RangeError("The current result filter cannot be represented by the verified export endpoint");
  }
  const query = {
    actor_id: auditExportFilter(filters.actor_id, "Actor", 200),
    action: auditExportFilter(filters.action, "Action", 200),
    resource_type: auditExportFilter(filters.resource_type, "Resource type", 100),
    search: auditExportFilter(filters.search, "Search", 100),
  };
  return `/audit-events/export${buildQuery(query)}`;
}

export function localAuditExportFilename(now = new Date()) {
  const date = new Date(now);
  if (!Number.isFinite(date.getTime())) throw new TypeError("A valid export time is required");
  const timestamp = date.toISOString().replace(/[-:]/gu, "").replace(/\.\d{3}Z$/u, "Z");
  return `secure-transmission-activity-${timestamp}.jsonl`;
}

function bytesToHex(value) {
  return [...new Uint8Array(value)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function auditExportSizeError(requestId) {
  return new ApiError("The activity export was empty or exceeded the 64 MiB browser safety limit. No file was downloaded; narrow the filters and try again.", {
    code: "audit_export_size_invalid",
    requestId,
  });
}

function declaredContentLength(response) {
  const raw = (response.headers.get("content-length") ?? "").trim();
  if (!/^\d+$/u.test(raw)) return null;
  const value = Number(raw);
  return Number.isSafeInteger(value) ? value : Number.POSITIVE_INFINITY;
}

async function readBoundedAuditExport(response) {
  const requestId = response.headers.get("x-request-id");
  const declaredBytes = declaredContentLength(response);
  if (declaredBytes !== null && declaredBytes > MAX_AUDIT_EXPORT_BYTES) {
    throw auditExportSizeError(requestId);
  }

  if (typeof response.body?.getReader !== "function") {
    const buffer = await response.arrayBuffer();
    if (buffer.byteLength < 1 || buffer.byteLength > MAX_AUDIT_EXPORT_BYTES) {
      throw auditExportSizeError(requestId);
    }
    return new Uint8Array(buffer);
  }

  const reader = response.body.getReader();
  const chunks = [];
  let totalBytes = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
      if (chunk.byteLength > MAX_AUDIT_EXPORT_BYTES - totalBytes) {
        try {
          await reader.cancel("Activity export exceeded the browser safety limit");
        } catch {
          // The bounded read has already failed closed; cancellation is best effort.
        }
        throw auditExportSizeError(requestId);
      }
      if (chunk.byteLength > 0) {
        chunks.push(chunk);
        totalBytes += chunk.byteLength;
      }
    }
  } finally {
    reader.releaseLock();
  }
  if (totalBytes < 1) throw auditExportSizeError(requestId);

  const bytes = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

export class ApiClient {
  constructor(options = {}) {
    this.baseUrl = options.baseUrl ?? API_BASE;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch?.bind(globalThis);
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.downloadTimeoutMs = options.downloadTimeoutMs ?? DEFAULT_DOWNLOAD_TIMEOUT_MS;
    this.cryptoImpl = Object.hasOwn(options, "cryptoImpl") ? options.cryptoImpl : globalThis.crypto;
    this.onUnauthorized = options.onUnauthorized ?? (() => {});
    this.csrfToken = "";

    if (typeof this.fetchImpl !== "function") {
      throw new TypeError("A fetch implementation is required");
    }
  }

  setCsrfToken(value) {
    this.csrfToken = typeof value === "string" ? value : "";
  }

  getCsrfToken() {
    return this.csrfToken;
  }

  async login(username, password, mfaCode = "") {
    const payload = { username, password };
    if (mfaCode) payload.mfa_code = mfaCode;
    return this.request("/auth/login", {
      method: "POST",
      body: payload,
      csrf: false,
    });
  }

  async me() {
    return this.request("/auth/me");
  }

  async logout() {
    try {
      return await this.request("/auth/logout", { method: "POST" });
    } finally {
      this.setCsrfToken("");
    }
  }

  async collection(path, params = {}) {
    const payload = await this.request(`${path}${buildQuery(params)}`);
    return normalizeCollection(payload, params);
  }

  async create(path, payload) {
    return this.request(path, { method: "POST", body: payload });
  }

  async update(path, payload) {
    return this.request(path, { method: "PATCH", body: payload });
  }

  async download(path) {
    assertRelativeApiPath(path);
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.downloadTimeoutMs);
    try {
      const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
        headers: new Headers({ Accept: "application/octet-stream, application/json" }),
        signal: controller.signal,
      });
      if (!response.ok) {
        const payload = await parseResponse(response);
        throw new ApiError(responseMessage(response.status, payload), {
          status: response.status,
          code: errorCode(payload),
          details: errorDetails(payload),
          requestId: response.headers.get("x-request-id"),
        });
      }
      const disposition = response.headers.get("content-disposition") ?? "";
      const matched = disposition.match(/filename\*?=(?:UTF-8'')?["']?([^"';\r\n]+)/i);
      let rawName = matched?.[1] ?? "secure-transmission-artifact";
      try {
        rawName = decodeURIComponent(rawName);
      } catch {
        rawName = "secure-transmission-artifact";
      }
      const fileName = rawName.replace(/[^a-zA-Z0-9._ -]/g, "_").slice(0, 180);
      const sha256 = (response.headers.get("x-content-sha256") ?? "").trim().toLowerCase();
      const contentLength = (response.headers.get("content-length") ?? "").trim();
      const scope = (response.headers.get("x-client-package-scope") ?? "").trim().toLowerCase();
      const sizeBytes = /^\d{1,12}$/.test(contentLength) ? Number(contentLength) : Number.NaN;
      if (
        !/^[a-f0-9]{64}$/.test(sha256)
        || !Number.isSafeInteger(sizeBytes)
        || sizeBytes < 1
        || sizeBytes > MAX_DOWNLOAD_BYTES
        || !["device", "generic"].includes(scope)
      ) {
        throw new ApiError("The service returned incomplete download integrity details.", {
          status: response.status,
          code: "download_metadata_invalid",
          requestId: response.headers.get("x-request-id"),
        });
      }
      const blob = await response.blob();
      if (blob.size !== sizeBytes) {
        throw new ApiError("The downloaded file size did not match the verified package metadata.", {
          status: response.status,
          code: "download_size_mismatch",
          requestId: response.headers.get("x-request-id"),
        });
      }
      return { blob, fileName, sha256, sizeBytes, scope };
    } catch (error) {
      if (error instanceof ApiError) throw error;
      if (error?.name === "AbortError") {
        throw new ApiError("The download timed out.", { code: "timeout", cause: error });
      }
      throw new ApiError("The download could not reach the local service.", {
        code: "network_error",
        cause: error,
      });
    } finally {
      clearTimeout(timeoutId);
    }
  }

  async downloadAuditExport(path) {
    assertRelativeApiPath(path);
    if (!/^\/audit-events\/export(?:\?|$)/u.test(path)) {
      throw new TypeError("Audit export must use the dedicated export endpoint");
    }
    if (typeof this.cryptoImpl?.subtle?.digest !== "function") {
      throw new ApiError("This browser cannot verify the activity export, so no file was downloaded.", {
        code: "audit_export_verification_unavailable",
      });
    }
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.downloadTimeoutMs);
    try {
      const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
        headers: new Headers({ Accept: "application/x-ndjson" }),
        signal: controller.signal,
      });
      if (!response.ok) {
        const payload = await parseResponse(response);
        const error = new ApiError(responseMessage(response.status, payload), {
          status: response.status,
          code: errorCode(payload),
          details: errorDetails(payload),
          requestId: response.headers.get("x-request-id"),
        });
        if (response.status === 401) this.onUnauthorized(error);
        throw error;
      }
      const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
      const expectedSha256 = (response.headers.get("x-content-sha256") ?? "").trim().toLowerCase();
      if (!contentType.startsWith("application/x-ndjson") || !/^[a-f0-9]{64}$/u.test(expectedSha256)) {
        throw new ApiError("The service did not provide a verifiable activity export. No file was downloaded.", {
          code: "audit_export_metadata_invalid",
          requestId: response.headers.get("x-request-id"),
        });
      }
      const bytes = await readBoundedAuditExport(response);
      let actualSha256;
      try {
        actualSha256 = bytesToHex(await this.cryptoImpl.subtle.digest("SHA-256", bytes));
      } catch (cause) {
        throw new ApiError("The browser could not verify the activity export. No file was downloaded.", {
          code: "audit_export_verification_failed",
          requestId: response.headers.get("x-request-id"),
          cause,
        });
      }
      if (actualSha256 !== expectedSha256) {
        throw new ApiError("The activity export did not match the server digest. No file was downloaded; treat repeated failures as an integrity incident.", {
          code: "audit_export_digest_mismatch",
          requestId: response.headers.get("x-request-id"),
        });
      }
      return {
        blob: new Blob([bytes], { type: "application/x-ndjson" }),
        sha256: actualSha256,
        sizeBytes: bytes.byteLength,
      };
    } catch (error) {
      if (error instanceof ApiError) throw error;
      if (error?.name === "AbortError") {
        throw new ApiError("The verified activity export timed out. No file was downloaded.", {
          code: "timeout",
          cause: error,
        });
      }
      throw new ApiError("The activity export could not reach the local service. No file was downloaded.", {
        code: "network_error",
        cause: error,
      });
    } finally {
      clearTimeout(timeoutId);
    }
  }

  async request(path, options = {}) {
    assertRelativeApiPath(path);
    const method = String(options.method ?? "GET").toUpperCase();
    const headers = normalizedHeaders(options.headers);
    const usesCsrf = options.csrf !== false && !SAFE_METHODS.has(method);
    let body = options.body;

    const isFormData = typeof FormData !== "undefined" && body instanceof FormData;
    if (body !== undefined && body !== null && !isFormData) {
      if (typeof body !== "string") body = JSON.stringify(body);
      if (!headers.has("Content-Type")) headers.set("Content-Type", "application/json");
    }

    if (usesCsrf && this.csrfToken) {
      headers.set("X-CSRF-Token", this.csrfToken);
    }
    if (usesCsrf && !this.csrfToken) {
      throw new ApiError("The session security token is unavailable. Refresh your session and try again.", {
        code: "csrf_token_missing",
      });
    }

    const controller = new AbortController();
    const abortFromCaller = () => controller.abort(options.signal?.reason);
    options.signal?.addEventListener("abort", abortFromCaller, { once: true });
    const timeoutId = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method,
        credentials: "same-origin",
        cache: "no-store",
        headers,
        body,
        signal: controller.signal,
      });
      const payload = await parseResponse(response);
      const responseCsrf = response.headers.get("x-csrf-token") ?? csrfFromPayload(payload);
      if (responseCsrf) this.setCsrfToken(responseCsrf);

      if (!response.ok) {
        const error = new ApiError(responseMessage(response.status, payload), {
          status: response.status,
          code: errorCode(payload),
          details: errorDetails(payload),
          requestId: response.headers.get("x-request-id"),
        });
        if (response.status === 401 && path !== "/auth/login") {
          this.onUnauthorized(error);
        }
        throw error;
      }

      return payload;
    } catch (error) {
      if (error instanceof ApiError) throw error;
      if (error?.name === "AbortError") {
        throw new ApiError("The local service did not respond in time.", {
          code: "timeout",
          cause: error,
        });
      }
      throw new ApiError("The administration service is unreachable on this network.", {
        code: "network_error",
        cause: error,
      });
    } finally {
      clearTimeout(timeoutId);
      options.signal?.removeEventListener("abort", abortFromCaller);
    }
  }
}

export function endpointFor(resource) {
  const endpoint = ENDPOINTS[resource];
  if (!endpoint) throw new TypeError(`Unknown API resource: ${resource}`);
  return endpoint;
}

export function itemPath(resource, id, suffix = "") {
  const endpoint = endpointFor(resource);
  const encodedId = encodeURIComponent(String(id));
  const safeSuffix = suffix ? `/${encodeURIComponent(String(suffix))}` : "";
  return `${endpoint}/${encodedId}${safeSuffix}`;
}

export function devicePostureReportsPath(deviceId) {
  return `${itemPath("devices", deviceId)}/posture/reports`;
}

export function devicePostureFindingsPath(deviceId) {
  return `${itemPath("devices", deviceId)}/posture/findings`;
}

export function devicePostureFindingAcknowledgementPath(deviceId, findingId) {
  return `${devicePostureFindingsPath(deviceId)}/${encodeURIComponent(String(findingId))}/acknowledge`;
}

export function applicationArtifactsPath(applicationId) {
  return itemPath("applications", applicationId, "artifacts");
}

export function auditVerificationPath() {
  return `${endpointFor("audit")}/verify`;
}
