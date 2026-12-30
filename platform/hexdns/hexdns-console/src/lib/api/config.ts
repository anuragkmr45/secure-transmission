export type ApiMode = "mock" | "api";

/**
 * API-mode browser traffic must stay on the console origin so that the BFF
 * owns the Manager credential and the browser sends only its session cookie.
 * An absolute Manager URL would bypass that boundary and expose the login
 * response to the browser, even though the React client does not persist it.
 */
export function validateApiBaseUrl(mode: ApiMode, value: string): string {
  const normalized = value.trim();
  if (mode === "api" && (!normalized.startsWith("/") || normalized.startsWith("//"))) {
    throw new Error(
      "VITE_HEXDNS_API_BASE_URL must be a same-origin path in API mode; configure the Manager URL on the server-side BFF",
    );
  }
  return normalized;
}

function env(name: string): string | undefined {
  const value = import.meta.env[name];
  return typeof value === "string" && value.trim() !== "" ? value.trim() : undefined;
}

function envFlag(name: string): boolean | undefined {
  const value = env(name);
  if (value == null) return undefined;
  const normalized = value.toLowerCase();
  if (["1", "true", "yes", "on"].includes(normalized)) return true;
  if (["0", "false", "no", "off"].includes(normalized)) return false;
  throw new Error(`${name} must be an explicit boolean`);
}

function resolveApiMode(): ApiMode {
  const configuredMode = env("VITE_HEXDNS_API_MODE")?.toLowerCase();
  if (configuredMode != null && configuredMode !== "api" && configuredMode !== "mock") {
    throw new Error("VITE_HEXDNS_API_MODE must be api or mock");
  }

  const useMocks = envFlag("VITE_HEXDNS_USE_MOCKS");
  if (configuredMode != null && useMocks != null && (configuredMode === "mock") !== useMocks) {
    throw new Error("VITE_HEXDNS_API_MODE conflicts with VITE_HEXDNS_USE_MOCKS");
  }

  if (configuredMode != null) return configuredMode;
  if (useMocks != null) return useMocks ? "mock" : "api";
  return import.meta.env.PROD ? "api" : "mock";
}

const apiMode = resolveApiMode();

export const apiConfig = {
  mode: apiMode,
  baseUrl: validateApiBaseUrl(apiMode, env("VITE_HEXDNS_API_BASE_URL") ?? "/"),
  timeoutMs: Number(env("VITE_HEXDNS_API_TIMEOUT_MS") ?? "15000"),
  appVersion: __HEXDNS_PRODUCT_VERSION__,
  environment: env("VITE_HEXDNS_ENVIRONMENT") ?? "airgap-lab",
};

export function isApiMode() {
  return apiConfig.mode === "api";
}

export function isMockMode() {
  return apiConfig.mode === "mock";
}
