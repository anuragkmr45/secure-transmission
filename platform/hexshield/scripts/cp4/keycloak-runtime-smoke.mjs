#!/usr/bin/env node
import http from "node:http";
import { randomBytes } from "node:crypto";
import { execFile } from "node:child_process";
import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";

import { createServer } from "../../services/api/server.js";

const execFileAsync = promisify(execFile);
const containerName = process.env.HEXSHIELD_CP4_KEYCLOAK_CONTAINER ?? "hexshield-cp4-keycloak-smoke";
const port = Number(process.env.HEXSHIELD_CP4_KEYCLOAK_PORT ?? 18090);
const image = process.env.HEXSHIELD_CP4_KEYCLOAK_IMAGE
  ?? "quay.io/keycloak/keycloak:26.4.7@sha256:9409c59bdfb65dbffa20b11e6f18b8abb9281d480c7ca402f51ed3d5977e6007";
const realm = "hexshield";
const clientId = "hexshield";
const redirectUri = "https://hexshield.example.test/api/v1/auth/callback";
const username = "operator@example.test";

function CookieJar() {
  this.cookies = new Map();
}

CookieJar.prototype.store = function store(headers) {
  const raw = headers?.["set-cookie"];
  const values = Array.isArray(headers)
    ? headers
    : typeof headers?.getSetCookie === "function"
      ? headers.getSetCookie()
      : typeof headers?.get === "function"
        ? [headers.get("set-cookie")].filter(Boolean)
        : Array.isArray(raw)
          ? raw
          : [raw].filter(Boolean);
  for (const value of values) {
    const pair = value.split(";")[0];
    const separator = pair.indexOf("=");
    if (separator > 0) {
      this.cookies.set(pair.slice(0, separator), pair.slice(separator + 1));
    }
  }
};

CookieJar.prototype.header = function header() {
  return [...this.cookies.entries()].map(([key, value]) => `${key}=${value}`).join("; ");
};

let tempDir;
let started = false;
let apiServer;

try {
  await cleanupExisting();
  const material = createLabMaterial();
  tempDir = await mkdtemp(join(tmpdir(), "hexshield-cp4-keycloak-"));
  await writeFile(join(tempDir, "hexshield-realm.json"), JSON.stringify(buildRealmImport(material), null, 2), { mode: 0o600 });
  await chmod(tempDir, 0o700);

  await docker([
    "run",
    "--rm",
    "-d",
    "--name",
    containerName,
    "-p",
    `127.0.0.1:${port}:8080`,
    "-e",
    "KC_BOOTSTRAP_ADMIN_USERNAME=admin",
    "-e",
    `KC_BOOTSTRAP_ADMIN_PASSWORD=${material.adminPassword}`,
    "-v",
    `${tempDir}:/opt/keycloak/data/import:ro`,
    "--security-opt",
    "no-new-privileges:true",
    image,
    "start-dev",
    "--import-realm",
  ]);
  started = true;
  const issuer = `http://127.0.0.1:${port}/realms/${realm}`;
  await waitForKeycloak(issuer);

  const previousSecret = process.env.HEXSHIELD_CP4_KEYCLOAK_CLIENT_MATERIAL;
  process.env.HEXSHIELD_CP4_KEYCLOAK_CLIENT_MATERIAL = material.clientSecret;
  apiServer = await createServer({
    pool: createAuthFakePool(),
    migrate: false,
    env: {
      HEXSHIELD_AUTH_MODE: "oidc",
      HEXSHIELD_AUTH_REQUIRED: "true",
      HEXSHIELD_OIDC_ISSUER: issuer,
      HEXSHIELD_OIDC_CLIENT_ID: clientId,
      HEXSHIELD_OIDC_CLIENT_SECRET_REF: "env:HEXSHIELD_CP4_KEYCLOAK_CLIENT_MATERIAL",
      HEXSHIELD_OIDC_REDIRECT_URI: redirectUri,
      HEXSHIELD_OIDC_ALLOW_HTTP_FOR_LAB: "true",
      HEXSHIELD_OIDC_EVIDENCE_KIND: "local-keycloak-runtime",
    },
  });
  await new Promise((resolve) => apiServer.listen(0, "127.0.0.1", resolve));
  const apiPort = apiServer.address().port;
  const apiJar = new CookieJar();
  const login = await httpJson(apiPort, "GET", "/api/v1/auth/oidc/login");
  apiJar.store(login.headers);
  assertSmoke(login.statusCode === 200, "HexShield OIDC login did not start");
  const authorizationUrl = new URL(login.body.authorization_url);
  assertSmoke(authorizationUrl.searchParams.get("code_challenge_method") === "S256", "PKCE S256 was not requested");

  const jar = new CookieJar();
  const loginPage = await fetchFollowingKeycloakRedirects(authorizationUrl, jar);
  assertSmoke(loginPage.response.status === 200, "Keycloak login page was not reachable");
  const loginHtml = await loginPage.response.text();
  const formAction = extractLoginFormAction(loginHtml, loginPage.url);
  const submitted = await fetchWithCookies(formAction, jar, {
    method: "POST",
    redirect: "manual",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      username,
      password: material.userPassword,
      credentialId: "",
    }),
  });
  const callbackLocation = submitted.response.headers.get("location");
  assertSmoke(callbackLocation, "Keycloak did not return an authorization callback");
  const callbackUrl = new URL(callbackLocation, formAction);
  assertSmoke(
    callbackUrl.origin === "https://hexshield.example.test",
    `Keycloak callback origin was unexpected: ${callbackUrl.origin}${callbackUrl.pathname}`,
  );
  assertSmoke(callbackUrl.searchParams.get("code"), "Keycloak callback code was missing");
  assertSmoke(callbackUrl.searchParams.get("state") === authorizationUrl.searchParams.get("state"), "OIDC state was not preserved");

  const callback = await httpJson(
    apiPort,
    "GET",
    `/api/v1/auth/callback?state=${encodeURIComponent(callbackUrl.searchParams.get("state"))}&code=${encodeURIComponent(callbackUrl.searchParams.get("code"))}`,
    undefined,
    { cookie: apiJar.header() },
  );
  assertSmoke(callback.statusCode === 201, "HexShield callback did not create a session");
  assertSmoke(callback.body.session?.user_id === username, "BFF session user did not match Keycloak identity");
  assertSmoke(callback.body.oidc?.issuer === issuer, "OIDC token issuer did not match Keycloak realm");
  assertSmoke(callback.body.contains_production_keycloak_evidence === false, "Production Keycloak evidence was overstated");
  assertSmoke(callback.body.contains_local_keycloak_runtime_evidence === true, "Local Keycloak runtime evidence was not marked");
  assertSmoke(!/id_token|access_token|refresh_token|Authorization|Bearer|PRIVATE KEY/i.test(JSON.stringify(callback.body)), "Callback exposed sensitive token material");

  const cookieHeader = callback.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");
  const protectedRead = await httpJson(apiPort, "GET", "/api/v1/auth/session", undefined, { cookie: cookieHeader });
  assertSmoke(protectedRead.statusCode === 200, "BFF session was not usable after Keycloak callback");

  console.log(JSON.stringify({
    ok: true,
    mode: "LOCAL_KEYCLOAK_RUNTIME",
    image,
    container_name: containerName,
    realm,
    client_id: clientId,
    issuer,
    authorization_code_flow_completed: true,
    pkce_method: authorizationUrl.searchParams.get("code_challenge_method"),
    session_user: callback.body.session.user_id,
    key_id: callback.body.oidc.key_id,
    contains_local_keycloak_runtime_evidence: true,
    contains_production_keycloak_evidence: false,
    contains_human_qa_signoff: false,
    qa_full_claimed: false,
  }, null, 2));
  if (previousSecret === undefined) {
    delete process.env.HEXSHIELD_CP4_KEYCLOAK_CLIENT_MATERIAL;
  } else {
    process.env.HEXSHIELD_CP4_KEYCLOAK_CLIENT_MATERIAL = previousSecret;
  }
} finally {
  if (apiServer) {
    await new Promise((resolve) => apiServer.close(resolve));
  }
  if (started) {
    await docker(["stop", containerName]).catch(() => {});
  }
  if (tempDir) {
    await rm(tempDir, { recursive: true, force: true });
  }
}

function createLabMaterial() {
  return {
    adminPassword: randomToken(),
    clientSecret: randomToken(),
    userPassword: randomToken(),
  };
}

function buildRealmImport(material) {
  return {
    realm,
    enabled: true,
    sslRequired: "none",
    roles: {
      realm: [{
        name: "operator",
        description: "Laboratory HexShield operator role",
      }],
    },
    clients: [{
      clientId,
      name: "HexShield",
      enabled: true,
      protocol: "openid-connect",
      publicClient: false,
      clientAuthenticatorType: "client-secret",
      secret: material.clientSecret,
      standardFlowEnabled: true,
      directAccessGrantsEnabled: false,
      redirectUris: [redirectUri],
      webOrigins: ["https://hexshield.example.test"],
      protocolMappers: [{
        name: "HexShield realm roles",
        protocol: "openid-connect",
        protocolMapper: "oidc-usermodel-realm-role-mapper",
        consentRequired: false,
        config: {
          "claim.name": "realm_access.roles",
          "jsonType.label": "String",
          multivalued: "true",
          "id.token.claim": "true",
          "access.token.claim": "true",
          "userinfo.token.claim": "true",
        },
      }],
      attributes: {
        "pkce.code.challenge.method": "S256",
      },
    }],
    users: [{
      username,
      email: username,
      enabled: true,
      emailVerified: true,
      firstName: "HexShield",
      lastName: "Operator",
      realmRoles: ["operator"],
      requiredActions: [],
      credentials: [{
        type: "password",
        value: material.userPassword,
        temporary: false,
      }],
    }],
  };
}

async function waitForKeycloak(issuer) {
  const deadline = Date.now() + 90000;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`${issuer}/protocol/openid-connect/certs`);
      if (response.ok) {
        return;
      }
    } catch {
      // retry until the startup deadline
    }
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  throw new Error("Keycloak runtime did not become ready");
}

async function fetchFollowingKeycloakRedirects(url, jar) {
  let current = new URL(url);
  for (let index = 0; index < 8; index += 1) {
    const result = await fetchWithCookies(current, jar, { redirect: "manual" });
    if (![301, 302, 303, 307, 308].includes(result.response.status)) {
      return { ...result, url: current };
    }
    const location = result.response.headers.get("location");
    assertSmoke(location, "Keycloak redirect was missing Location");
    current = new URL(location, current);
  }
  throw new Error("Keycloak login redirected too many times");
}

async function fetchWithCookies(url, jar, options = {}) {
  const headers = new Headers(options.headers ?? {});
  const cookie = jar.header();
  if (cookie) {
    headers.set("cookie", cookie);
  }
  const response = await fetch(url, { ...options, headers, redirect: "manual" });
  jar.store(response.headers);
  return { response };
}

function extractLoginFormAction(html, baseUrl) {
  const formMatch = html.match(/<form[^>]+(?:id="kc-form-login"[^>]+)?action="([^"]+)"/i);
  assertSmoke(formMatch?.[1], "Keycloak login form action was not found");
  return new URL(decodeHtmlAttribute(formMatch[1]), baseUrl);
}

function decodeHtmlAttribute(value) {
  return value
    .replaceAll("&amp;", "&")
    .replaceAll("&quot;", "\"")
    .replaceAll("&#39;", "'")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">");
}

function createAuthFakePool() {
  const sessions = new Map();
  return {
    sessions,
    async query(sql, params = []) {
      if (sql.includes("INSERT INTO bff_sessions")) {
        const row = {
          id: params[0],
          user_id: params[1],
          oidc_subject: params[2],
          roles: JSON.parse(params[3]),
          mfa_level: params[4],
          csrf_token_hash: params[5],
          expires_at: params[6],
          step_up_expires_at: params[7],
          device_id: params[8],
          device_managed: params[9],
          device_revoked: params[10],
          created_at: new Date().toISOString(),
          revoked_at: null,
        };
        sessions.set(row.id, row);
        return { rowCount: 1, rows: [row] };
      }
      if (sql.includes("FROM bff_sessions") && sql.includes("WHERE id = $1")) {
        const row = sessions.get(params[0]);
        return row ? { rowCount: 1, rows: [row] } : { rowCount: 0, rows: [] };
      }
      if (sql.includes("UPDATE bff_sessions")) {
        const row = sessions.get(params[0]);
        if (row) {
          row.revoked_at = row.revoked_at ?? new Date().toISOString();
          return { rowCount: 1, rows: [{ id: row.id }] };
        }
        return { rowCount: 0, rows: [] };
      }
      if (sql.includes("INSERT INTO bff_session_events")) {
        return { rowCount: 1, rows: [] };
      }
      return { rowCount: 0, rows: [] };
    },
  };
}

function httpJson(port, method, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
    const request = http.request({
      method,
      hostname: "127.0.0.1",
      port,
      path,
      headers: {
        "content-type": "application/json",
        "content-length": payload?.length ?? 0,
        ...headers,
      },
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      resolve({
        statusCode: response.statusCode,
        headers: response.headers,
        body: JSON.parse(Buffer.concat(chunks).toString("utf8")),
      });
    });
    request.on("error", reject);
    if (payload) {
      request.write(payload);
    }
    request.end();
  });
}

async function cleanupExisting() {
  const existing = await docker(["ps", "-a", "--filter", `name=^/${containerName}$`, "--format", "{{.Names}}"]);
  if (existing.stdout.trim() === containerName) {
    await docker(["stop", containerName]).catch(() => {});
    await docker(["rm", containerName]).catch(() => {});
  }
}

function docker(args) {
  return execFileAsync("docker", args, { maxBuffer: 1024 * 1024 });
}

function assertSmoke(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

function randomToken() {
  return randomBytes(32).toString("base64url");
}
