import { apiConfig } from "./config";

export interface ApiEnvelope<T> {
  data: T;
  meta?: {
    requestId?: string;
    timestamp?: string;
  };
  errors?: ApiErrorItem[];
}

export interface ApiErrorItem {
  code: string;
  message: string;
  field?: string;
  severity?: string;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId?: string;
  readonly errors: ApiErrorItem[];

  constructor(
    status: number,
    message: string,
    code = "API_ERROR",
    requestId?: string,
    errors: ApiErrorItem[] = [],
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.errors = errors;
  }
}

const MAX_RENDERED_REQUEST_ID_LENGTH = 80;
const UUID_REQUEST_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const PREFIXED_UUID_REQUEST_ID =
  /^req-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const LOCAL_FALLBACK_REQUEST_ID = /^req-\d{10,17}-[0-9a-f]+$/i;
const MANAGER_FALLBACK_REQUEST_ID = /^\d{14}\.\d{9}$/;
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const OIDC_STEP_UP_PATH = "/api/v1/auth/oidc/step-up";
const LOCAL_REAUTHENTICATION_PATH = "/reauthenticate";
const MFA_VERIFICATION_PATH = "/security";

// Versions before the BFF boundary used browser storage for bearer sessions.
// Remove those exact, first-party keys when a user opens a current console so
// an upgrade cannot leave a stale credential readable by application scripts.
const LEGACY_BROWSER_CREDENTIAL_KEYS = [
  "hexdns.sessionToken",
  "hexdns.accessToken",
  "hexdns.refreshToken",
] as const;

export interface BrowserCredentialCleanupOptions {
  /** Remove the non-sensitive mock walkthrough role when entering API mode. */
  clearMockRole?: boolean;
}

export function clearLegacyBrowserCredentials(options: BrowserCredentialCleanupOptions = {}) {
  if (typeof window === "undefined") return;
  const keys = options.clearMockRole
    ? [...LEGACY_BROWSER_CREDENTIAL_KEYS, "hexdns.demoRole"]
    : LEGACY_BROWSER_CREDENTIAL_KEYS;
  for (const storageName of ["localStorage", "sessionStorage"] as const) {
    try {
      const storage = window[storageName];
      for (const key of keys) storage.removeItem(key);
    } catch {
      // Storage can be unavailable in private/restricted browsing contexts.
    }
  }
}

function knownRequestIdForDisplay(value: unknown): string | undefined {
  if (typeof value !== "string" || value.length === 0) return undefined;
  if (value.length > MAX_RENDERED_REQUEST_ID_LENGTH) return undefined;
  if (
    !UUID_REQUEST_ID.test(value) &&
    !PREFIXED_UUID_REQUEST_ID.test(value) &&
    !LOCAL_FALLBACK_REQUEST_ID.test(value) &&
    !MANAGER_FALLBACK_REQUEST_ID.test(value)
  ) {
    return undefined;
  }
  return value;
}

function echoedRequestIdForDisplay(value: unknown, outboundRequestId: string) {
  const candidate = knownRequestIdForDisplay(value);
  return candidate === outboundRequestId ? candidate : undefined;
}

let csrfToken: string | undefined;

export function newIdempotencyKey(prefix = "ui") {
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) {
    return `${prefix}-${crypto.randomUUID()}`;
  }
  return `${prefix}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

export interface ApiRequestOptions {
  method?: string;
  body?: unknown;
  headers?: Record<string, string>;
  idempotencyKey?: string | true;
  timeoutMs?: number;
}

export async function apiRequest<T>(path: string, options: ApiRequestOptions = {}): Promise<T> {
  const controller = new AbortController();
  const outboundRequestId = newIdempotencyKey("req");
  const timeout = globalThis.setTimeout(
    () => controller.abort(),
    options.timeoutMs ?? apiConfig.timeoutMs,
  );
  try {
    const headers = new Headers(options.headers);
    // API mode uses the BFF's opaque session cookie. Never allow a browser
    // caller to reintroduce bearer custody by supplying an Authorization header.
    headers.delete("authorization");
    headers.set("Accept", "application/json");
    headers.set("X-Request-ID", outboundRequestId);
    if (options.body !== undefined) headers.set("Content-Type", "application/json");
    const method = options.method ?? (options.body === undefined ? "GET" : "POST");
    if (!SAFE_METHODS.has(method) && csrfToken) {
      headers.set("X-HexDNS-CSRF-Token", csrfToken);
    }
    if (options.idempotencyKey) {
      headers.set(
        "Idempotency-Key",
        options.idempotencyKey === true ? newIdempotencyKey() : options.idempotencyKey,
      );
    }

    const response = await fetch(toURL(path), {
      method,
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      credentials: "same-origin",
      signal: controller.signal,
    });
    const nextCsrfToken = response.headers.get("X-HexDNS-CSRF-Token");
    if (nextCsrfToken) csrfToken = nextCsrfToken;
    if (response.status === 401 && !nextCsrfToken) csrfToken = undefined;
    const headerRequestId = echoedRequestIdForDisplay(
      response.headers.get("X-Request-ID"),
      outboundRequestId,
    );
    const text = await response.text();
    const parsed = parseJSON(text);
    const envelope = looksLikeEnvelope<T>(parsed)
      ? parsed
      : { data: parsed as T, meta: { requestId: headerRequestId } };
    const errorItems = envelope.errors ?? [];
    if (!response.ok || errorItems.length > 0) {
      const first = errorItems[0];
      const responseRequestId =
        echoedRequestIdForDisplay(envelope.meta?.requestId, outboundRequestId) ?? headerRequestId;
      if (response.status === 428 && typeof window !== "undefined") {
        const currentBrowserPath = `${window.location.pathname}${window.location.search}${window.location.hash}`;
        const redirect =
          first?.code === "OIDC_STEP_UP_REQUIRED"
            ? oidcStepUpRedirectPath(response.headers.get("location"), currentBrowserPath)
            : first?.code === "LOCAL_STEP_UP_REQUIRED"
              ? localReauthenticationPath(response.headers.get("location"), currentBrowserPath)
              : first?.code === "MFA_REQUIRED"
                ? mfaVerificationPath(currentBrowserPath)
                : undefined;
        if (redirect) window.location.assign(redirect);
      }
      throw new ApiError(
        response.status,
        first?.message ?? response.statusText ?? "Manager API request failed",
        first?.code ?? `HTTP_${response.status}`,
        responseRequestId,
        errorItems,
      );
    }
    return envelope.data;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error instanceof DOMException && error.name === "AbortError") {
      throw new ApiError(0, "Manager API request timed out", "REQUEST_TIMEOUT");
    }
    throw new ApiError(
      0,
      error instanceof Error ? error.message : "Manager API request failed",
      "NETWORK_ERROR",
    );
  } finally {
    globalThis.clearTimeout(timeout);
  }
}

function toURL(path: string) {
  if (/^https?:\/\//i.test(path) || path.startsWith("//")) {
    throw new ApiError(
      0,
      "Manager API request must use a same-origin BFF path",
      "BFF_ORIGIN_REQUIRED",
    );
  }
  const base = apiConfig.baseUrl.replace(/\/+$/, "");
  const cleanPath = path.startsWith("/") ? path : `/${path}`;
  return `${base}${cleanPath}`;
}

function parseJSON(text: string): unknown {
  if (!text.trim()) return null;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

function looksLikeEnvelope<T>(value: unknown): value is ApiEnvelope<T> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const hasData = "data" in value;
  if (!("errors" in value)) return hasData;
  if (!Array.isArray(value.errors) || (!hasData && value.errors.length === 0)) return false;
  const validErrors = value.errors.every(
    (item) =>
      !!item &&
      typeof item === "object" &&
      !Array.isArray(item) &&
      "code" in item &&
      typeof item.code === "string" &&
      "message" in item &&
      typeof item.message === "string",
  );
  return validErrors && (hasData || value.errors.length > 0);
}

export function apiErrorMessage(error: unknown) {
  if (error instanceof ApiError) {
    const requestId = knownRequestIdForDisplay(error.requestId);
    const suffix = requestId ? ` Request ${requestId}.` : "";
    if (error.status === 0 && error.code === "REQUEST_TIMEOUT") {
      return `Manager API request timed out.${suffix}`;
    }
    if (error.status === 0) return `Manager API request failed. Check your connection.${suffix}`;
    if (error.status === 401 && error.code === "INVALID_CREDENTIALS") {
      return `Password is incorrect. Try again.${suffix}`;
    }
    if (error.status === 401) return `Authentication required.${suffix}`;
    if (error.status === 403) return `You do not have permission for this action.${suffix}`;
    if (error.status === 404) return `The requested object was not found.${suffix}`;
    if (error.status === 409) return `The current state conflicts with this action.${suffix}`;
    if (
      error.status === 428 &&
      (error.code === "OIDC_STEP_UP_REQUIRED" || error.code === "LOCAL_STEP_UP_REQUIRED")
    ) {
      return `Sign in again, then retry the action.${suffix}`;
    }
    if (error.status === 428 && error.code === "MFA_REQUIRED") {
      return `Verify MFA, then retry the action.${suffix}`;
    }
    if (error.status === 429) return `Too many requests. Try again later.${suffix}`;
    if (error.status === 422 || error.status === 400) {
      const safeMessage =
        error.code === "SCHEDULE_TIME_INVALID" || error.code === "SCHEDULE_TIME_NOT_FUTURE"
          ? "Choose a valid future date and time."
          : error.code === "INVALID_JSON"
            ? "Manager rejected the request body."
            : "Manager rejected the request.";
      return `${safeMessage}${suffix}`;
    }
    return `Manager API request failed.${suffix}`;
  }
  return "Unexpected client error.";
}

export function isMutationOutcomeUncertain(error: unknown) {
  return (
    error instanceof ApiError &&
    (error.status === 0 ||
      error.status === 408 ||
      (error.status >= 200 && error.status <= 299) ||
      (error.status >= 500 && error.status <= 599))
  );
}

export function isUnauthorized(error: unknown) {
  return error instanceof ApiError && error.status === 401;
}

export function oidcStepUpRedirectPath(
  responseLocation: string | null,
  currentBrowserPath: string,
) {
  if (responseLocation !== OIDC_STEP_UP_PATH || !validBrowserReturnPath(currentBrowserPath)) {
    return undefined;
  }
  return `${OIDC_STEP_UP_PATH}?return_to=${encodeURIComponent(currentBrowserPath)}`;
}

export function localReauthenticationPath(
  responseLocation: string | null,
  currentBrowserPath: string,
) {
  if (
    responseLocation !== LOCAL_REAUTHENTICATION_PATH ||
    !validBrowserReturnPath(currentBrowserPath) ||
    currentBrowserPath === LOCAL_REAUTHENTICATION_PATH ||
    currentBrowserPath.startsWith(`${LOCAL_REAUTHENTICATION_PATH}?`) ||
    currentBrowserPath.startsWith(`${LOCAL_REAUTHENTICATION_PATH}#`)
  ) {
    return undefined;
  }
  return `${LOCAL_REAUTHENTICATION_PATH}?return_to=${encodeURIComponent(currentBrowserPath)}`;
}

export function localReauthenticationReturnPath(value: unknown) {
  return validBrowserReturnPath(value) &&
    value !== LOCAL_REAUTHENTICATION_PATH &&
    !value.startsWith(`${LOCAL_REAUTHENTICATION_PATH}?`) &&
    !value.startsWith(`${LOCAL_REAUTHENTICATION_PATH}#`)
    ? value
    : undefined;
}

export function mfaVerificationPath(currentBrowserPath: string) {
  if (
    !validBrowserReturnPath(currentBrowserPath) ||
    currentBrowserPath === MFA_VERIFICATION_PATH ||
    currentBrowserPath.startsWith(`${MFA_VERIFICATION_PATH}?tab=mfa`) ||
    currentBrowserPath.startsWith(`${MFA_VERIFICATION_PATH}#`)
  ) {
    return undefined;
  }
  return `${MFA_VERIFICATION_PATH}?tab=mfa&return_to=${encodeURIComponent(currentBrowserPath)}`;
}

function validBrowserReturnPath(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 2048 &&
    value.startsWith("/") &&
    !value.startsWith("//") &&
    !value.startsWith("/api/") &&
    !value.includes("\\") &&
    !hasAsciiControl(value)
  );
}

function hasAsciiControl(value: string) {
  return Array.from(value, (character) => character.charCodeAt(0)).some(
    (codePoint) => codePoint < 0x20 || codePoint === 0x7f,
  );
}
