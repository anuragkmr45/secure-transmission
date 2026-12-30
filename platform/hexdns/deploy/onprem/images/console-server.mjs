import {
  createReadStream,
  existsSync,
  lstatSync,
  readFileSync,
  statSync,
} from "node:fs";
import { createServer as createHTTPServer } from "node:http";
import { createServer as createHTTPSServer } from "node:https";
import {
  extname,
  isAbsolute,
  join,
  normalize,
  relative as relativePath,
  resolve,
  sep,
} from "node:path";
import { Readable } from "node:stream";
import { Pool } from "pg";

import app from "./dist/server/server.js";
import {
  createBffSessionHandler,
  createNodeBffMiddleware,
  parseTrustedProxyAddresses,
} from "./bff-session.mjs";
import {
  createMemoryBffSessionStore,
  createPostgresBffSessionStore,
  parseBffRateLimitHashKeyring,
  parseBffSessionKeyring,
  validateBffPostgresConnectionString,
} from "./bff-session-store.mjs";
import {
  buildContentSecurityPolicy,
  createCspNonce,
} from "./csp-security.server.mjs";
import { createOidcClient } from "./oidc-client.mjs";
import { installTlsCertificateReload, readTlsKeyPair } from "./tls-reload.mjs";

const host = process.env.HOST || "0.0.0.0";
const port = Number(process.env.PORT || "443");
const certFile = process.env.HEXDNS_CONSOLE_TLS_CERT_FILE || "/tls/server.crt";
const keyFile = process.env.HEXDNS_CONSOLE_TLS_KEY_FILE || "/tls/server.key";
const clientRoot = resolve("./dist/client");
const usingTLS = existsSync(certFile) && existsSync(keyFile);
const allowInsecureHTTP = process.env.HEXDNS_BFF_ALLOW_INSECURE_HTTP === "true";
const managerBaseUrl =
  process.env.HEXDNS_BFF_MANAGER_URL ||
  process.env.HEXDNS_API_BASE_URL ||
  "https://hexdns-manager.lan.internal:8443";
const publicOrigin =
  process.env.HEXDNS_BFF_PUBLIC_ORIGIN || "https://hexdns-manager.lan.internal";
const trustedProxyAddresses = parseTrustedProxyAddresses(
  process.env.HEXDNS_BFF_TRUSTED_PROXY_ADDRESSES,
);
const managerCAFile = process.env.HEXDNS_BFF_MANAGER_CA_FILE || "/tls/ca.crt";
const managerClientCertificateFile =
  process.env.HEXDNS_BFF_MANAGER_CLIENT_CERT_FILE?.trim() || undefined;
const managerClientKeyFile =
  process.env.HEXDNS_BFF_MANAGER_CLIENT_KEY_FILE?.trim() || undefined;

function writeBffSecurityEvent(event) {
  console.warn(
    JSON.stringify({
      schemaVersion: "hexdns.bff.security-event/v1",
      observedAt: new Date().toISOString(),
      severity: "warning",
      eventType: event.eventType,
      affectedSessionCount: event.affectedSessionCount,
    }),
  );
}

const authMode = (process.env.HEXDNS_BFF_AUTH_MODE || "local")
  .trim()
  .toLowerCase();
if (authMode !== "local" && authMode !== "oidc") {
  throw new Error("HEXDNS_BFF_AUTH_MODE must be local or oidc");
}
const localStepUpMaxAgeMs =
  authMode === "local"
    ? positiveIntegerEnvironment(
        "HEXDNS_BFF_LOCAL_STEP_UP_MAX_AGE_SECONDS",
        300,
      ) * 1000
    : undefined;

let oidcClient;
let oidcStepUpMaxAgeMs;
if (authMode === "oidc") {
  const issuer = requiredEnvironment("HEXDNS_BFF_OIDC_ISSUER");
  const clientId = requiredEnvironment("HEXDNS_BFF_OIDC_CLIENT_ID");
  const clientSecretFile =
    process.env.HEXDNS_BFF_OIDC_CLIENT_SECRET_FILE?.trim();
  if (usingTLS && !clientSecretFile) {
    throw new Error(
      "production OIDC requires HEXDNS_BFF_OIDC_CLIENT_SECRET_FILE",
    );
  }
  const clientSecret = clientSecretFile
    ? readServerSecret(clientSecretFile, "OIDC client secret")
    : undefined;
  // Validate the mounted secret at startup, then resolve it again for each
  // provider request so an atomic secret-file replacement can be rolled out
  // with an overlap window without exposing the value to the browser.
  const clientSecretProvider = clientSecretFile
    ? () => readServerSecret(clientSecretFile, "OIDC client secret")
    : undefined;
  const oidcCAFile = process.env.HEXDNS_BFF_OIDC_CA_FILE?.trim();
  const requiredAcrValues = exactSpaceSeparatedEnvironment(
    "HEXDNS_BFF_OIDC_REQUIRED_ACR_VALUES",
  );
  const requiredAmrValues = exactSpaceSeparatedEnvironment(
    "HEXDNS_BFF_OIDC_REQUIRED_AMR_VALUES",
  );
  const maxAuthenticationAgeSeconds = positiveIntegerEnvironment(
    "HEXDNS_BFF_OIDC_MAX_AUTH_AGE_SECONDS",
    900,
  );
  const stepUpMaxAgeSeconds = positiveIntegerEnvironment(
    "HEXDNS_BFF_OIDC_STEP_UP_MAX_AGE_SECONDS",
    300,
  );
  if (stepUpMaxAgeSeconds > maxAuthenticationAgeSeconds) {
    throw new Error(
      "HEXDNS_BFF_OIDC_STEP_UP_MAX_AGE_SECONDS must not exceed HEXDNS_BFF_OIDC_MAX_AUTH_AGE_SECONDS",
    );
  }
  oidcStepUpMaxAgeMs = stepUpMaxAgeSeconds * 1000;
  oidcClient = createOidcClient({
    issuer,
    clientId,
    clientSecret,
    clientSecretProvider,
    redirectUri: `${publicOrigin}/api/v1/auth/oidc/callback`,
    caFile: oidcCAFile && existsSync(oidcCAFile) ? oidcCAFile : undefined,
    allowInsecureHTTP: !usingTLS && allowInsecureHTTP,
    requiredAcrValues,
    requiredAmrValues,
    maxAuthenticationAgeSeconds,
    requireAuthenticationAssurance: usingTLS,
  });
}

if (!usingTLS && !allowInsecureHTTP) {
  throw new Error(
    "BFF startup requires console TLS; set HEXDNS_BFF_ALLOW_INSECURE_HTTP=true only for a bounded development environment",
  );
}

const sessionStoreMode = (
  process.env.HEXDNS_BFF_SESSION_STORE || (usingTLS ? "postgres" : "memory")
)
  .trim()
  .toLowerCase();
if (sessionStoreMode !== "memory" && sessionStoreMode !== "postgres") {
  throw new Error("HEXDNS_BFF_SESSION_STORE must be memory or postgres");
}

let sessionStore;
let rateLimitHashKeys;
if (sessionStoreMode === "memory") {
  if (
    usingTLS &&
    process.env.HEXDNS_BFF_ALLOW_PROCESS_LOCAL_SESSION_STORE !== "true"
  ) {
    throw new Error(
      "production TLS requires the PostgreSQL BFF session store; process-local storage needs an explicit bounded rollback override",
    );
  }
  sessionStore = createMemoryBffSessionStore();
} else {
  const databaseUrlFile =
    process.env.HEXDNS_BFF_DATABASE_URL_FILE ||
    "/run/secrets/hexdns-bff-database-url";
  const keyringFile =
    process.env.HEXDNS_BFF_SESSION_KEYRING_FILE ||
    "/run/secrets/hexdns-bff-session-keyring";
  const rateLimitHashKeyFile =
    process.env.HEXDNS_BFF_RATE_LIMIT_HASH_KEY_FILE ||
    "/run/secrets/hexdns-bff-rate-limit-hash-key";
  const databaseUrl = validateBffPostgresConnectionString(
    readServerSecret(databaseUrlFile, "BFF database URL"),
  );
  const keyring = parseBffSessionKeyring(
    readBoundedPrivateFile(keyringFile, "BFF session keyring", 16 * 1024),
  );
  const rateLimitHashKeyring = parseBffRateLimitHashKeyring(
    readServerSecret(rateLimitHashKeyFile, "BFF rate-limit hash keyring"),
  );
  rateLimitHashKeys = [
    rateLimitHashKeyring.keys[rateLimitHashKeyring.activeKeyId],
    ...Object.keys(rateLimitHashKeyring.keys)
      .filter((id) => id !== rateLimitHashKeyring.activeKeyId)
      .sort()
      .map((id) => rateLimitHashKeyring.keys[id]),
  ];
  const databaseTlsMode = (
    process.env.HEXDNS_BFF_DATABASE_TLS_MODE || "verify-full"
  )
    .trim()
    .toLowerCase();
  let databaseTLS;
  if (databaseTlsMode === "verify-full") {
    const databaseCAFile =
      process.env.HEXDNS_BFF_DATABASE_CA_FILE || "/tls/database-ca.crt";
    if (!existsSync(databaseCAFile)) {
      throw new Error(
        "verify-full BFF database TLS requires HEXDNS_BFF_DATABASE_CA_FILE",
      );
    }
    databaseTLS = {
      ca: readFileSync(databaseCAFile),
      rejectUnauthorized: true,
    };
  } else if (databaseTlsMode === "disable") {
    if (usingTLS && process.env.HEXDNS_BFF_ALLOW_INSECURE_DATABASE !== "true") {
      throw new Error(
        "production TLS forbids an unencrypted BFF database connection without an explicit bounded rollback override",
      );
    }
    databaseTLS = false;
  } else {
    throw new Error(
      "HEXDNS_BFF_DATABASE_TLS_MODE must be verify-full or disable",
    );
  }
  const pool = new Pool({
    connectionString: databaseUrl,
    ssl: databaseTLS,
    application_name: "hexdns-console-bff",
    max: positiveIntegerEnvironment("HEXDNS_BFF_DATABASE_POOL_MAX", 10),
    connectionTimeoutMillis: positiveIntegerEnvironment(
      "HEXDNS_BFF_DATABASE_CONNECT_TIMEOUT_MS",
      5_000,
    ),
    idleTimeoutMillis: positiveIntegerEnvironment(
      "HEXDNS_BFF_DATABASE_IDLE_TIMEOUT_MS",
      30_000,
    ),
    query_timeout: positiveIntegerEnvironment(
      "HEXDNS_BFF_DATABASE_QUERY_TIMEOUT_MS",
      15_000,
    ),
    statement_timeout: positiveIntegerEnvironment(
      "HEXDNS_BFF_DATABASE_STATEMENT_TIMEOUT_MS",
      15_000,
    ),
    lock_timeout: positiveIntegerEnvironment(
      "HEXDNS_BFF_DATABASE_LOCK_TIMEOUT_MS",
      5_000,
    ),
    idle_in_transaction_session_timeout: positiveIntegerEnvironment(
      "HEXDNS_BFF_DATABASE_IDLE_TRANSACTION_TIMEOUT_MS",
      20_000,
    ),
  });
  pool.on("error", () => {
    console.error("HexDNS BFF database idle connection failed");
  });
  sessionStore = createPostgresBffSessionStore({ pool, keyring });
  try {
    await sessionStore.assertReady();
  } catch {
    await sessionStore.close().catch(() => undefined);
    throw new Error(
      "BFF PostgreSQL session store failed its startup readiness contract",
    );
  }
}

const bffHandler = createBffSessionHandler({
  managerBaseUrl,
  allowedOrigin: publicOrigin,
  secureCookies: usingTLS,
  managerCAFile: existsSync(managerCAFile) ? managerCAFile : undefined,
  managerClientCertificateFile,
  managerClientKeyFile,
  authMode,
  oidcClient,
  localStepUpMaxAgeMs,
  oidcStepUpMaxAgeMs,
  onSecurityEvent: writeBffSecurityEvent,
  sessionStore,
  sessionAbsoluteTtlMs: requiredPositiveIntegerEnvironment(
    "HEXDNS_BFF_SESSION_ABSOLUTE_TTL_MS",
  ),
  sessionIdleTtlMs: requiredPositiveIntegerEnvironment(
    "HEXDNS_BFF_SESSION_IDLE_TTL_MS",
  ),
  maxSessions: requiredPositiveIntegerEnvironment("HEXDNS_BFF_MAX_SESSIONS"),
  loginRateLimitWindowMs: positiveIntegerEnvironment(
    "HEXDNS_BFF_LOGIN_RATE_LIMIT_WINDOW_MS",
    60_000,
  ),
  loginRateLimitMaxAttempts: positiveIntegerEnvironment(
    "HEXDNS_BFF_LOGIN_RATE_LIMIT_MAX_ATTEMPTS",
    10,
  ),
  loginAccountRateLimitWindowMs: positiveIntegerEnvironment(
    "HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_WINDOW_MS",
    300_000,
  ),
  loginAccountRateLimitMaxAttempts: positiveIntegerEnvironment(
    "HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_MAX_ATTEMPTS",
    10,
  ),
  apiRateLimitWindowMs: positiveIntegerEnvironment(
    "HEXDNS_BFF_API_RATE_LIMIT_WINDOW_MS",
    60_000,
  ),
  apiRateLimitMaxRequests: positiveIntegerEnvironment(
    "HEXDNS_BFF_API_RATE_LIMIT_MAX_REQUESTS",
    600,
  ),
  rateLimitMaxKeysPerLimiter: positiveIntegerEnvironment(
    "HEXDNS_BFF_RATE_LIMIT_MAX_KEYS_PER_LIMITER",
    20_000,
  ),
  rateLimitHashKeys,
});
const bffMiddleware = createNodeBffMiddleware(bffHandler, {
  protocol: usingTLS ? "https" : "http",
  trustedProxyAddresses,
});

const contentTypes = new Map([
  [".css", "text/css; charset=utf-8"],
  [".html", "text/html; charset=utf-8"],
  [".js", "text/javascript; charset=utf-8"],
  [".json", "application/json; charset=utf-8"],
  [".map", "application/json; charset=utf-8"],
  [".svg", "image/svg+xml"],
  [".png", "image/png"],
  [".jpg", "image/jpeg"],
  [".jpeg", "image/jpeg"],
  [".webp", "image/webp"],
  [".woff", "font/woff"],
  [".woff2", "font/woff2"],
]);

function staticPath(pathname) {
  const decoded = decodeURIComponent(pathname);
  const relative = normalize(decoded.replace(/^\/+/, ""));
  const fullPath = resolve(join(clientRoot, relative));
  const pathFromRoot = relativePath(clientRoot, fullPath);
  if (
    isAbsolute(pathFromRoot) ||
    pathFromRoot === ".." ||
    pathFromRoot.startsWith(`..${sep}`)
  ) {
    return undefined;
  }
  if (!existsSync(fullPath) || !statSync(fullPath).isFile()) return undefined;
  return fullPath;
}

function serveStatic(req, res, pathname) {
  if (!pathname.startsWith("/assets/")) return false;
  const file = staticPath(pathname);
  if (!file) return false;
  res.statusCode = 200;
  res.setHeader(
    "content-type",
    contentTypes.get(extname(file)) || "application/octet-stream",
  );
  res.setHeader("cache-control", "public, max-age=31536000, immutable");
  if (req.method === "HEAD") {
    res.end();
    return true;
  }
  createReadStream(file).pipe(res);
  return true;
}

async function handle(req, res) {
  const nonce = createCspNonce();
  try {
    applySecurityHeaders(res, nonce);
    const protocol = req.socket.encrypted ? "https" : "http";
    const url = new URL(
      req.url || "/",
      `${protocol}://${req.headers.host || "localhost"}`,
    );
    let continueToApplication = false;
    await bffMiddleware(req, res, () => {
      continueToApplication = true;
    });
    if (!continueToApplication) return;

    if (serveStatic(req, res, url.pathname)) return;

    const headers = new Headers();
    for (const [name, value] of Object.entries(req.headers)) {
      if (Array.isArray(value)) {
        for (const item of value) headers.append(name, item);
      } else if (value !== undefined) {
        headers.set(name, value);
      }
    }

    const hasBody = req.method !== "GET" && req.method !== "HEAD";
    const request = new Request(url, {
      method: req.method,
      headers,
      body: hasBody ? req : undefined,
      duplex: hasBody ? "half" : undefined,
    });

    const response = await app.fetch(request, { context: { nonce } });
    res.statusCode = response.status;
    response.headers.forEach((value, name) => res.setHeader(name, value));
    // The network-facing server, not the SSR application, owns these headers.
    applySecurityHeaders(res, nonce);

    if (req.method === "HEAD" || !response.body) {
      res.end();
      return;
    }
    Readable.fromWeb(response.body).pipe(res);
  } catch (error) {
    console.error(error);
    if (res.headersSent) {
      res.destroy();
      return;
    }
    res.statusCode = 500;
    res.setHeader("content-type", "text/plain; charset=utf-8");
    applySecurityHeaders(res, nonce);
    res.end("HexDNS console failed to handle the request.\n");
  }
}

function applySecurityHeaders(response, nonce) {
  response.setHeader(
    "content-security-policy",
    buildContentSecurityPolicy(nonce),
  );
  response.setHeader("cross-origin-opener-policy", "same-origin");
  response.setHeader(
    "permissions-policy",
    "camera=(), geolocation=(), microphone=()",
  );
  response.setHeader("referrer-policy", "no-referrer");
  response.setHeader("x-content-type-options", "nosniff");
  response.setHeader("x-frame-options", "DENY");
  if (usingTLS)
    response.setHeader("strict-transport-security", "max-age=31536000");
}

function requiredEnvironment(name) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} is required when OIDC is active`);
  return value;
}

function positiveIntegerEnvironment(name, fallback) {
  const value = process.env[name]?.trim() ?? String(fallback);
  if (!/^[1-9][0-9]*$/.test(value)) {
    throw new Error(`${name} must be a positive integer`);
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) {
    throw new Error(`${name} must be a positive integer`);
  }
  return parsed;
}

function requiredPositiveIntegerEnvironment(name) {
  const value = process.env[name]?.trim();
  if (!value) {
    throw new Error(`${name} is required`);
  }
  return positiveIntegerEnvironment(name, value);
}

function exactSpaceSeparatedEnvironment(name) {
  const value = process.env[name];
  if (value == null || value === "") return [];
  if (
    value !== value.trim() ||
    Buffer.byteLength(value, "utf8") > 4096 ||
    !/^[\x21-\x7e]+(?: [\x21-\x7e]+)*$/.test(value)
  ) {
    throw new Error(
      `${name} must be a bounded single-space-separated ASCII list`,
    );
  }
  return value.split(" ");
}

function readServerSecret(path, label) {
  const value = readBoundedPrivateFile(path, label, 8 * 1024).trim();
  if (!value || value.length > 8192 || /[\r\n]/.test(value)) {
    throw new Error(`${label} file must contain one bounded non-empty value`);
  }
  return value;
}

function readBoundedPrivateFile(path, label, maximumBytes) {
  const metadata = lstatSync(path);
  if (
    !metadata.isFile() ||
    metadata.isSymbolicLink() ||
    metadata.size <= 0 ||
    metadata.size > maximumBytes
  ) {
    throw new Error(`${label} file must be a bounded regular non-symlink file`);
  }
  if ((metadata.mode & 0o077) !== 0) {
    throw new Error(
      `${label} file must not be accessible to group or other users`,
    );
  }
  return readFileSync(path, "utf8");
}

const server = usingTLS
  ? createHTTPSServer({ ...readTlsKeyPair(certFile, keyFile) }, handle)
  : createHTTPServer(handle);

const reloadTlsCertificate = usingTLS
  ? installTlsCertificateReload(server, certFile, keyFile)
  : undefined;

server.listen(port, host, () => {
  const scheme = usingTLS ? "https" : "http";
  console.log(`hexdns console listening on ${scheme}://${host}:${port}`);
});

let stopping = false;
async function stopServer() {
  if (stopping) return;
  stopping = true;
  const forced = setTimeout(() => process.exit(1), 10_000);
  forced.unref();
  await new Promise((resolveClose) => server.close(resolveClose));
  await sessionStore.close?.();
  clearTimeout(forced);
}

process.on("SIGHUP", () => {
  if (reloadTlsCertificate) {
    try {
      reloadTlsCertificate();
      console.log("hexdns console TLS certificate reloaded");
    } catch {
      console.warn(
        "hexdns console TLS certificate reload failed; retaining current certificate",
      );
    }
  }
  if (bffHandler.reloadManagerTransport) {
    try {
      bffHandler.reloadManagerTransport();
      console.log("hexdns BFF Manager transport credentials reloaded");
    } catch {
      console.warn(
        "hexdns BFF Manager transport credential reload failed; retaining current bundle",
      );
    }
  }
});

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.once(signal, () => {
    void stopServer()
      .then(() => process.exit(0))
      .catch(() => process.exit(1));
  });
}
