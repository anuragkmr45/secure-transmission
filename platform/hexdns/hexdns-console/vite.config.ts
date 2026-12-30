// @lovable.dev/vite-tanstack-config already includes the following — do NOT add them manually
// or the app will break with duplicate plugins:
//   - tanstackStart, viteReact, tailwindcss, tsConfigPaths, nitro (build-only using cloudflare as a default target),
//     componentTagger (dev-only), VITE_* env injection, @ path alias, React/TanStack dedupe,
//     error logger plugins, and sandbox detection (port/host/strictPort).
// You can pass additional config via defineConfig({ vite: { ... }, etc... }) if needed.
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { defineConfig } from "@lovable.dev/vite-tanstack-config";
import { loadEnv, type Plugin } from "vite";
import {
  createBffSessionHandler,
  createNodeBffMiddleware,
  parseTrustedProxyAddresses,
} from "./server/bff-session.mjs";
import { createOidcClient } from "./server/oidc-client.mjs";

const productVersionPattern =
  /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?$/;

function requireProductVersion(name: string, value: unknown, expected?: string): string {
  if (typeof value !== "string" || !productVersionPattern.test(value)) {
    throw new Error(`${name} is missing or is not a valid raw product version`);
  }
  if (expected != null && value !== expected) {
    throw new Error(`${name} conflicts with the console package version`);
  }
  return value;
}

const packageMetadata = JSON.parse(
  readFileSync(resolve(process.cwd(), "package.json"), "utf8"),
) as { version?: unknown };
const productVersion = requireProductVersion("package.json version", packageMetadata.version);

function explicitBoolean(name: string, value: string | undefined): boolean | undefined {
  const normalized = value?.trim().toLowerCase();
  if (!normalized) return undefined;
  if (["1", "true", "yes", "on"].includes(normalized)) return true;
  if (["0", "false", "no", "off"].includes(normalized)) return false;
  throw new Error(`${name} must be an explicit boolean`);
}

function optionalPositiveInteger(name: string, value: string | undefined): number | undefined {
  const normalized = value?.trim();
  if (!normalized) return undefined;
  if (!/^[1-9][0-9]*$/.test(normalized)) {
    throw new Error(`${name} must be a positive integer`);
  }
  const parsed = Number(normalized);
  if (!Number.isSafeInteger(parsed)) {
    throw new Error(`${name} must be a positive integer`);
  }
  return parsed;
}

function frontendModeContract(): Plugin {
  return {
    name: "hexdns-frontend-mode-contract",
    enforce: "pre",
    config(_config, { command, mode }) {
      const loadedEnv = loadEnv(mode, process.cwd(), "VITE_");
      const configuredMode = (process.env.VITE_HEXDNS_API_MODE ?? loadedEnv.VITE_HEXDNS_API_MODE)
        ?.trim()
        .toLowerCase();
      if (configuredMode != null && configuredMode !== "api" && configuredMode !== "mock") {
        throw new Error("VITE_HEXDNS_API_MODE must be api or mock");
      }

      const useMocks = explicitBoolean(
        "VITE_HEXDNS_USE_MOCKS",
        process.env.VITE_HEXDNS_USE_MOCKS ?? loadedEnv.VITE_HEXDNS_USE_MOCKS,
      );
      if (configuredMode != null && useMocks != null && (configuredMode === "mock") !== useMocks) {
        throw new Error("VITE_HEXDNS_API_MODE conflicts with VITE_HEXDNS_USE_MOCKS");
      }

      const resolvedMode =
        configuredMode ??
        (useMocks == null ? (command === "build" ? "api" : "mock") : useMocks ? "mock" : "api");
      if (command === "build" && resolvedMode === "mock") {
        throw new Error("production console builds cannot enable mock authentication or data");
      }
    },
  };
}

for (const name of ["HEXDNS_PRODUCT_VERSION", "VITE_HEXDNS_APP_VERSION"] as const) {
  if (Object.hasOwn(process.env, name)) {
    requireProductVersion(name, process.env[name], productVersion);
  }
}

// Vite gives process variables precedence over .env files. Inspect every local
// Vite env file independently so a canonical process value cannot hide a stale
// ignored file during a release build. Rejected values are never included in errors.
for (const entry of readdirSync(process.cwd(), { withFileTypes: true })) {
  if (!entry.isFile() || (entry.name !== ".env" && !entry.name.startsWith(".env."))) continue;
  const body = readFileSync(resolve(process.cwd(), entry.name), "utf8");
  for (const line of body.split(/\r?\n/)) {
    const match = line.match(/^\s*(?:export\s+)?VITE_HEXDNS_APP_VERSION\s*=\s*(.*?)\s*$/);
    if (!match) continue;
    let value = match[1];
    if (
      value.length >= 2 &&
      ((value.startsWith('"') && value.endsWith('"')) ||
        (value.startsWith("'") && value.endsWith("'")))
    ) {
      value = value.slice(1, -1);
    }
    requireProductVersion(`${entry.name} VITE_HEXDNS_APP_VERSION`, value, productVersion);
  }
}

const devEnv = loadEnv("development", process.cwd(), "VITE_");
const bffEnv = loadEnv("development", process.cwd(), "HEXDNS_BFF_");
const apiProxyTarget = devEnv.VITE_HEXDNS_DEV_PROXY_TARGET?.trim();
const apiProxyCAFile = devEnv.VITE_HEXDNS_DEV_PROXY_CA_FILE?.trim();
const bffManagerTarget =
  process.env.HEXDNS_BFF_MANAGER_URL?.trim() ??
  bffEnv.HEXDNS_BFF_MANAGER_URL?.trim() ??
  apiProxyTarget;
const bffPublicOrigin =
  process.env.HEXDNS_BFF_PUBLIC_ORIGIN?.trim() ?? bffEnv.HEXDNS_BFF_PUBLIC_ORIGIN?.trim();
const bffPublicOriginHost = bffPublicOrigin ? new URL(bffPublicOrigin).hostname : undefined;
const bffPublicOriginProtocol = bffPublicOrigin
  ? (new URL(bffPublicOrigin).protocol.replace(":", "") as "http" | "https")
  : "http";
const bffSecureCookies =
  explicitBoolean(
    "HEXDNS_BFF_SECURE_COOKIES",
    process.env.HEXDNS_BFF_SECURE_COOKIES ?? bffEnv.HEXDNS_BFF_SECURE_COOKIES,
  ) ?? bffPublicOriginProtocol === "https";
const bffTrustedProxyAddresses = parseTrustedProxyAddresses(
  process.env.HEXDNS_BFF_TRUSTED_PROXY_ADDRESSES ?? bffEnv.HEXDNS_BFF_TRUSTED_PROXY_ADDRESSES,
);
const configuredBffAuthMode =
  process.env.HEXDNS_BFF_AUTH_MODE?.trim().toLowerCase() ??
  bffEnv.HEXDNS_BFF_AUTH_MODE?.trim().toLowerCase() ??
  "local";
if (configuredBffAuthMode !== "local" && configuredBffAuthMode !== "oidc") {
  throw new Error("HEXDNS_BFF_AUTH_MODE must be local or oidc");
}
const bffAuthMode: "local" | "oidc" = configuredBffAuthMode;
const configuredLocalStepUpMaxAgeSeconds = optionalPositiveInteger(
  "HEXDNS_BFF_LOCAL_STEP_UP_MAX_AGE_SECONDS",
  process.env.HEXDNS_BFF_LOCAL_STEP_UP_MAX_AGE_SECONDS ??
    bffEnv.HEXDNS_BFF_LOCAL_STEP_UP_MAX_AGE_SECONDS,
);
const bffLocalStepUpMaxAgeMs =
  bffAuthMode === "local" && configuredLocalStepUpMaxAgeSeconds != null
    ? configuredLocalStepUpMaxAgeSeconds * 1000
    : undefined;
const bffSessionLimits = {
  sessionAbsoluteTtlMs: optionalPositiveInteger(
    "HEXDNS_BFF_SESSION_ABSOLUTE_TTL_MS",
    process.env.HEXDNS_BFF_SESSION_ABSOLUTE_TTL_MS ?? bffEnv.HEXDNS_BFF_SESSION_ABSOLUTE_TTL_MS,
  ),
  sessionIdleTtlMs: optionalPositiveInteger(
    "HEXDNS_BFF_SESSION_IDLE_TTL_MS",
    process.env.HEXDNS_BFF_SESSION_IDLE_TTL_MS ?? bffEnv.HEXDNS_BFF_SESSION_IDLE_TTL_MS,
  ),
  maxSessions: optionalPositiveInteger(
    "HEXDNS_BFF_MAX_SESSIONS",
    process.env.HEXDNS_BFF_MAX_SESSIONS ?? bffEnv.HEXDNS_BFF_MAX_SESSIONS,
  ),
};
const bffRateLimits = {
  loginRateLimitWindowMs: optionalPositiveInteger(
    "HEXDNS_BFF_LOGIN_RATE_LIMIT_WINDOW_MS",
    process.env.HEXDNS_BFF_LOGIN_RATE_LIMIT_WINDOW_MS ??
      bffEnv.HEXDNS_BFF_LOGIN_RATE_LIMIT_WINDOW_MS,
  ),
  loginRateLimitMaxAttempts: optionalPositiveInteger(
    "HEXDNS_BFF_LOGIN_RATE_LIMIT_MAX_ATTEMPTS",
    process.env.HEXDNS_BFF_LOGIN_RATE_LIMIT_MAX_ATTEMPTS ??
      bffEnv.HEXDNS_BFF_LOGIN_RATE_LIMIT_MAX_ATTEMPTS,
  ),
  loginAccountRateLimitWindowMs: optionalPositiveInteger(
    "HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_WINDOW_MS",
    process.env.HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_WINDOW_MS ??
      bffEnv.HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_WINDOW_MS,
  ),
  loginAccountRateLimitMaxAttempts: optionalPositiveInteger(
    "HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_MAX_ATTEMPTS",
    process.env.HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_MAX_ATTEMPTS ??
      bffEnv.HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_MAX_ATTEMPTS,
  ),
  apiRateLimitWindowMs: optionalPositiveInteger(
    "HEXDNS_BFF_API_RATE_LIMIT_WINDOW_MS",
    process.env.HEXDNS_BFF_API_RATE_LIMIT_WINDOW_MS ?? bffEnv.HEXDNS_BFF_API_RATE_LIMIT_WINDOW_MS,
  ),
  apiRateLimitMaxRequests: optionalPositiveInteger(
    "HEXDNS_BFF_API_RATE_LIMIT_MAX_REQUESTS",
    process.env.HEXDNS_BFF_API_RATE_LIMIT_MAX_REQUESTS ??
      bffEnv.HEXDNS_BFF_API_RATE_LIMIT_MAX_REQUESTS,
  ),
  rateLimitMaxKeysPerLimiter: optionalPositiveInteger(
    "HEXDNS_BFF_RATE_LIMIT_MAX_KEYS_PER_LIMITER",
    process.env.HEXDNS_BFF_RATE_LIMIT_MAX_KEYS_PER_LIMITER ??
      bffEnv.HEXDNS_BFF_RATE_LIMIT_MAX_KEYS_PER_LIMITER,
  ),
};
const qualityCacheDir =
  process.env.HEXDNS_FRONTEND_QUALITY_CONTAINER === "true"
    ? `/tmp/vite-cache-${process.env.VITE_HEXDNS_USE_MOCKS === "true" ? "mock" : "api"}`
    : undefined;

if (apiProxyTarget && !apiProxyCAFile) {
  throw new Error(
    "VITE_HEXDNS_DEV_PROXY_CA_FILE is required when VITE_HEXDNS_DEV_PROXY_TARGET is set",
  );
}

if (bffManagerTarget && !bffPublicOrigin) {
  throw new Error("HEXDNS_BFF_PUBLIC_ORIGIN is required when the development BFF is enabled");
}

function developmentBff(): Plugin {
  return {
    name: "hexdns-development-bff",
    configureServer(server) {
      if (!bffManagerTarget || !bffPublicOrigin) return;
      const oidcIssuer =
        process.env.HEXDNS_BFF_OIDC_ISSUER?.trim() ?? bffEnv.HEXDNS_BFF_OIDC_ISSUER?.trim();
      const oidcClientId =
        process.env.HEXDNS_BFF_OIDC_CLIENT_ID?.trim() ?? bffEnv.HEXDNS_BFF_OIDC_CLIENT_ID?.trim();
      if (bffAuthMode === "oidc" && (!oidcIssuer || !oidcClientId)) {
        throw new Error(
          "HEXDNS_BFF_OIDC_ISSUER and HEXDNS_BFF_OIDC_CLIENT_ID are required when OIDC is active",
        );
      }
      const oidcClient =
        bffAuthMode === "oidc"
          ? createOidcClient({
              issuer: oidcIssuer,
              clientId: oidcClientId,
              redirectUri: `${bffPublicOrigin}/api/v1/auth/oidc/callback`,
              allowInsecureHTTP: true,
            })
          : undefined;
      const handler = createBffSessionHandler({
        managerBaseUrl: bffManagerTarget,
        allowedOrigin: bffPublicOrigin,
        secureCookies: bffSecureCookies,
        managerCAFile: apiProxyCAFile ? resolve(process.cwd(), apiProxyCAFile) : undefined,
        authMode: bffAuthMode,
        oidcClient,
        localStepUpMaxAgeMs: bffLocalStepUpMaxAgeMs,
        ...bffSessionLimits,
        ...bffRateLimits,
      });
      server.middlewares.use(
        createNodeBffMiddleware(handler, {
          protocol: bffPublicOriginProtocol,
          trustedProxyAddresses: bffTrustedProxyAddresses,
        }),
      );
    },
  };
}

export default defineConfig({
  plugins: [frontendModeContract(), developmentBff()],
  tanstackStart: {
    // Redirect TanStack Start's bundled server entry to src/server.ts (our SSR error wrapper).
    // nitro/vite builds from this
    server: { entry: "server" },
  },
  vite: {
    cacheDir: qualityCacheDir,
    define: {
      __HEXDNS_PRODUCT_VERSION__: JSON.stringify(productVersion),
    },
    server: {
      allowedHosts: Array.from(
        new Set(
          ["hexdns.corp.internal", "hexdns-manager.lan.internal", "dns.hexmon.internal", bffPublicOriginHost].filter(
            (host): host is string => Boolean(host),
          ),
        ),
      ),
    },
  },
});
