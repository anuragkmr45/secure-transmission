import assert from "node:assert/strict";
import { lstatSync, readFileSync } from "node:fs";
import { createServer as createHttpsServer } from "node:https";

import { Pool } from "pg";

import {
  createBffSessionHandler,
  createManagerTransport,
  createNodeBffMiddleware,
} from "../../server/bff-session.mjs";
import {
  createPostgresBffSessionStore,
  parseBffRateLimitHashKeyring,
  parseBffSessionKeyring,
} from "../../server/bff-session-store.mjs";
import { createOidcClient, OidcRefreshTokenRejectedError } from "../../server/oidc-client.mjs";

const origin = "https://bff:3443";
const issuer = "https://keycloak:8443/realms/hexdns-live";
const clientSecret = requiredSecretFile("HEXDNS_LIVE_OIDC_CLIENT_SECRET_FILE");
const keystorePassword = requiredEnvironment("HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD");
const tlsDirectory = requiredEnvironment("HEXDNS_LIVE_OIDC_TLS_DIRECTORY");
const managerTlsDirectory = requiredEnvironment("HEXDNS_LIVE_OIDC_MANAGER_TLS_DIRECTORY");
const runtimeDatabaseUrl = requiredEnvironment("HEXDNS_LIVE_OIDC_RUNTIME_DATABASE_URL");
const keyring = parseBffSessionKeyring(requiredEnvironment("HEXDNS_LIVE_OIDC_SESSION_KEYRING"));
const rateLimitHashKeyring = parseBffRateLimitHashKeyring(
  requiredEnvironment("HEXDNS_LIVE_OIDC_RATE_LIMIT_HASH_KEYRING"),
);
const rateLimitHashKeys = [
  rateLimitHashKeyring.keys[rateLimitHashKeyring.activeKeyId],
  ...Object.keys(rateLimitHashKeyring.keys)
    .filter((id) => id !== rateLimitHashKeyring.activeKeyId)
    .sort()
    .map((id) => rateLimitHashKeyring.keys[id]),
];
const runtimePool = new Pool({
  connectionString: runtimeDatabaseUrl,
  ssl: false,
  max: 4,
  connectionTimeoutMillis: 5_000,
  query_timeout: 15_000,
  statement_timeout: 15_000,
  lock_timeout: 5_000,
  idle_in_transaction_session_timeout: 20_000,
});
const sessionStore = createPostgresBffSessionStore({ pool: runtimePool, keyring });
await sessionStore.assertReady();
const postgresStoreReady = true;

const provider = createOidcClient({
  issuer,
  clientId: "hexdns-console",
  clientSecret,
  redirectUri: `${origin}/api/v1/auth/oidc/callback`,
  caFile: `${tlsDirectory}/ca.crt`,
  clockSkewMs: 1_000,
  jwksTtlMs: 10_000,
  requiredAcrValues: ["1"],
  maxAuthenticationAgeSeconds: 120,
  requireAuthenticationAssurance: true,
});

let retainedRefreshCredential;
let retainedSubject;
const retainedCredentials = new Set();
let refreshCalls = 0;
let cleanupCalls = 0;
let managerRequests = 0;
let priorManagerCredential;
let accessTokenChanged = false;
let managerOidcAuthorized = false;
let managerTlsValidated = false;
let managerAuthenticationAssuranceEnforced = false;
let authenticationAssuranceEnforced = false;

const oidcClient = Object.freeze({
  issuer: provider.issuer,
  authorizationURL: (values) => provider.authorizationURL(values),
  async exchangeAuthorizationCode(values) {
    const result = await provider.exchangeAuthorizationCode(values);
    recordAuthenticationAssurance(result);
    retainedRefreshCredential = result.refreshToken;
    retainedSubject = result.subject;
    retainCredentials(result);
    return result;
  },
  async refreshTokens(values) {
    refreshCalls += 1;
    const result = await provider.refreshTokens(values);
    recordAuthenticationAssurance(result);
    retainedRefreshCredential = result.refreshToken;
    retainedSubject = result.subject;
    retainCredentials(result);
    return result;
  },
  async revokeTokens(values) {
    cleanupCalls += 1;
    return provider.revokeTokens(values);
  },
});

const managerClient = createManagerTransport({
  managerBaseUrl: "https://manager:8443",
  caFile: `${managerTlsDirectory}/manager-ca.crt`,
  clientCertificateFile: `${managerTlsDirectory}/bff-manager-client.crt`,
  clientKeyFile: `${managerTlsDirectory}/bff-manager-client.key`,
  timeoutMs: 15_000,
});

const bff = createBffSessionHandler({
  managerBaseUrl: "https://manager:8443",
  allowedOrigin: origin,
  secureCookies: true,
  authMode: "oidc",
  oidcClient,
  sessionStore,
  managerTransport: trackedManagerTransport,
  rateLimitHashKeys,
  sessionAbsoluteTtlMs: 120_000,
  sessionIdleTtlMs: 60_000,
  oidcStepUpMaxAgeMs: 5_000,
  oidcRefreshSkewMs: 1_000,
  loginRateLimitMaxAttempts: 20,
  apiRateLimitMaxRequests: 100,
});
const middleware = createNodeBffMiddleware(bff, { protocol: "https" });

const server = createHttpsServer(
  {
    pfx: readFileSync(`${tlsDirectory}/bff.p12`),
    passphrase: keystorePassword,
  },
  (request, response) => {
    void route(request, response).catch(() => {
      writeJson(response, 500, { status: "failed" });
    });
  },
);

server.listen(3443, "0.0.0.0", () => {
  process.stdout.write("live-oidc-bff: READY\n");
});

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => {
    server.close(() => {
      void sessionStore.close().finally(() => process.exit(0));
    });
  });
}

async function route(request, response) {
  const url = new URL(request.url ?? "/", origin);
  if (url.pathname === "/__qa/provider-ready" && request.method === "GET") {
    await oidcClient.authorizationURL({
      state: "provider-readiness-state",
      nonce: "provider-readiness-nonce",
      codeChallenge: "provider-readiness-code-challenge",
    });
    writeJson(response, 200, { ready: true });
    return;
  }
  if (url.pathname === "/__qa/state" && request.method === "GET") {
    const database = await postgresEvidence();
    writeJson(response, 200, {
      managerRequests,
      refreshCalls,
      cleanupCalls,
      accessTokenChanged,
      managerOidcAuthorized,
      managerTlsValidated,
      managerAuthenticationAssuranceEnforced,
      authenticationAssuranceEnforced,
      confidentialClient: true,
      postgresStoreReady,
      ...database,
    });
    return;
  }
  if (url.pathname === "/__qa/revocation-status" && request.method === "POST") {
    writeJson(response, 200, {
      refreshTokenRejected: await refreshCredentialWasRejected(),
    });
    return;
  }
  if (url.pathname === "/overview" && request.method === "GET") {
    response.writeHead(200, {
      "cache-control": "no-store",
      "content-type": "text/html; charset=utf-8",
    });
    response.end(
      "<!doctype html><html><head><title>HexDNS live OIDC QA</title></head>" +
        "<body><main>Authenticated through the HexDNS BFF</main></body></html>",
    );
    return;
  }
  await middleware(request, response, () => {
    writeJson(response, 404, { status: "not_found" });
  });
}

async function trackedManagerTransport(request, credential) {
  assert.equal(typeof credential, "string");
  assert.ok(credential.length > 32);
  if (priorManagerCredential !== undefined && priorManagerCredential !== credential) {
    accessTokenChanged = true;
  }
  priorManagerCredential = credential;
  managerRequests += 1;
  const response = await managerClient(request, credential);
  managerTlsValidated = true;
  if (new URL(request.url).pathname === "/api/v1/auth/me" && response.ok) {
    const envelope = await response.clone().json();
    const actor = envelope.data;
    managerOidcAuthorized =
      typeof actor?.id === "string" &&
      actor.type === "user" &&
      actor.displayName === "QA Operator" &&
      actor.roles?.includes("Platform Admin") &&
      actor.permissions?.includes("*");
    if (managerOidcAuthorized) managerAuthenticationAssuranceEnforced = true;
  }
  return response;
}

async function postgresEvidence() {
  let managerRelationAccessDenied = false;
  try {
    await runtimePool.query("SELECT id FROM users LIMIT 1");
  } catch (error) {
    managerRelationAccessDenied =
      error?.code === "42501" && /permission denied/.test(error.message);
  }
  assert.equal(managerRelationAccessDenied, true);

  const result = await runtimePool.query(`
    SELECT ciphertext
    FROM bff_session_state
    WHERE kind = 'session'
  `);
  for (const row of result.rows) {
    assert.ok(Buffer.isBuffer(row.ciphertext));
    for (const credential of retainedCredentials) {
      assert.equal(row.ciphertext.includes(Buffer.from(credential, "utf8")), false);
    }
  }
  return {
    managerRelationAccessDenied,
    encryptedSessionRows: result.rowCount,
  };
}

function retainCredentials(result) {
  for (const name of ["accessToken", "refreshToken", "idToken"]) {
    const value = result[name];
    if (typeof value === "string" && value.length > 0) retainedCredentials.add(value);
  }
}

function recordAuthenticationAssurance(result) {
  assert.equal(result.acr, "1");
  assert.equal(Number.isSafeInteger(result.authenticatedAt), true);
  assert.equal(Number.isSafeInteger(result.assuranceExpiresAt), true);
  assert.ok(result.assuranceExpiresAt > Date.now());
  authenticationAssuranceEnforced = true;
}

async function refreshCredentialWasRejected() {
  if (
    typeof retainedRefreshCredential !== "string" ||
    retainedRefreshCredential.length < 32 ||
    typeof retainedSubject !== "string"
  ) {
    return false;
  }
  try {
    await provider.refreshTokens({
      refreshToken: retainedRefreshCredential,
      subject: retainedSubject,
    });
    return false;
  } catch (error) {
    return error instanceof OidcRefreshTokenRejectedError;
  }
}

function writeJson(response, status, value) {
  const body = `${JSON.stringify(value)}\n`;
  response.writeHead(status, {
    "cache-control": "no-store",
    "content-length": Buffer.byteLength(body),
    "content-type": "application/json; charset=utf-8",
  });
  response.end(body);
}

function requiredEnvironment(name) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} is required`);
  return value;
}

function requiredSecretFile(name) {
  const path = requiredEnvironment(name);
  const metadata = lstatSync(path);
  if (!metadata.isFile() || (metadata.mode & 0o077) !== 0) {
    throw new Error(`${name} must identify a private regular file`);
  }
  const value = readFileSync(path, "utf8").trim();
  if (!value) throw new Error(`${name} is empty`);
  return value;
}
