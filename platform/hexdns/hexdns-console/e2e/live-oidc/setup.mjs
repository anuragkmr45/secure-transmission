import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { request as httpsRequest } from "node:https";

import { Pool } from "pg";

import {
  createPostgresBffSessionStore,
  parseBffSessionKeyring,
} from "../../server/bff-session-store.mjs";

const managerBaseUrl = "https://manager:8443";
const oidcSubject = "hexdns-live-oidc-qa-user";
const oidcIssuer = "https://keycloak:8443/realms/hexdns-live";
const adminDatabaseUrl = requiredEnvironment("HEXDNS_LIVE_OIDC_ADMIN_DATABASE_URL");
const runtimeDatabaseUrl = requiredEnvironment("HEXDNS_LIVE_OIDC_RUNTIME_DATABASE_URL");
const runtimePassword = requiredEnvironment("HEXDNS_LIVE_OIDC_RUNTIME_DATABASE_PASSWORD");
const managerPassword = requiredEnvironment("HEXDNS_LIVE_OIDC_MANAGER_PASSWORD");
const managerTlsDirectory = requiredEnvironment("HEXDNS_LIVE_OIDC_MANAGER_TLS_DIRECTORY");
const managerCA = readFileSync(`${managerTlsDirectory}/manager-ca.crt`);
const managerClientCertificate = readFileSync(`${managerTlsDirectory}/bff-manager-client.crt`);
const managerClientKey = readFileSync(`${managerTlsDirectory}/bff-manager-client.key`);
const keyring = parseBffSessionKeyring(requiredEnvironment("HEXDNS_LIVE_OIDC_SESSION_KEYRING"));

const adminPool = new Pool({ connectionString: adminDatabaseUrl, ssl: false, max: 2 });
let sessionStore;

try {
  await waitForManager();
  await assert.rejects(managerRequestWithoutClientCertificate("/readyz"));
  assert.equal((await rawManagerRequest("/readyz", {}, true, 5_000)).status, 200);
  await provisionRuntimeRole();

  const runtimePool = new Pool({ connectionString: runtimeDatabaseUrl, ssl: false, max: 2 });
  sessionStore = createPostgresBffSessionStore({ pool: runtimePool, keyring });
  await sessionStore.assertReady();
  await assert.rejects(runtimePool.query("SELECT id FROM users LIMIT 1"), /permission denied/);

  const bootstrap = await managerRequest("/api/v1/auth/bootstrap", {
    method: "POST",
    headers: { "Idempotency-Key": "live-oidc-bootstrap" },
    body: {
      username: "qa-operator",
      password: managerPassword,
      displayName: "QA Operator",
      email: "qa-operator@invalid.example",
    },
    expectedStatus: 201,
  });
  const userId = bootstrap.data?.user?.id;
  assert.match(userId, /^[0-9a-f-]{36}$/);

  const login = await managerRequest("/api/v1/auth/login", {
    method: "POST",
    body: { username: "qa-operator", password: managerPassword },
    expectedStatus: 200,
  });
  const localCredential = login.data?.token;
  assert.equal(typeof localCredential, "string");
  assert.ok(localCredential.length > 32);

  const binding = await managerRequest("/api/v1/security/identity/oidc-bindings", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${localCredential}`,
      "Idempotency-Key": "live-oidc-binding",
    },
    body: { subject: oidcSubject, userId },
    expectedStatus: 201,
  });
  assert.equal(binding.data?.issuer, oidcIssuer);
  assert.equal(binding.data?.subject, oidcSubject);
  assert.equal(binding.data?.userId, userId);
  assert.equal(binding.data?.status, "active");

  const bindings = await managerRequest("/api/v1/security/identity/oidc-bindings", {
    headers: { Authorization: `Bearer ${localCredential}` },
    expectedStatus: 200,
  });
  assert.ok(
    bindings.data.some(
      (value) =>
        value.issuer === oidcIssuer &&
        value.subject === oidcSubject &&
        value.userId === userId &&
        value.status === "active",
    ),
  );

  writeFileSync(
    "/artifacts/manager-mtls-result.json",
    `${JSON.stringify({
      managerTlsValidated: true,
      managerMutualTlsRequired: true,
    })}\n`,
    { encoding: "utf8", mode: 0o600 },
  );

  process.stdout.write("live-oidc-setup: READY\n");
} finally {
  if (sessionStore) await sessionStore.close().catch(() => undefined);
  await adminPool.end().catch(() => undefined);
}

async function provisionRuntimeRole() {
  await adminPool.query(`
    DO $provision$
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'hexdns_bff_session_runtime') THEN
        CREATE ROLE hexdns_bff_session_runtime NOLOGIN
          NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
      END IF;
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'hexdns_bff_live') THEN
        CREATE ROLE hexdns_bff_live LOGIN INHERIT
          NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
      END IF;
    END
    $provision$;
  `);
  await adminPool.query(`
    ALTER ROLE hexdns_bff_session_runtime NOLOGIN
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
  `);
  await adminPool.query(`
    ALTER ROLE hexdns_bff_live LOGIN INHERIT
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
  `);
  await adminPool.query(
    "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM hexdns_bff_session_runtime, hexdns_bff_live",
  );
  await adminPool.query(
    "REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM hexdns_bff_session_runtime, hexdns_bff_live",
  );
  await adminPool.query(
    "REVOKE CREATE ON SCHEMA public FROM hexdns_bff_session_runtime, hexdns_bff_live",
  );
  await adminPool.query("GRANT USAGE ON SCHEMA public TO hexdns_bff_session_runtime");
  await adminPool.query(`
    GRANT SELECT, INSERT, UPDATE, DELETE
      ON TABLE bff_session_state, bff_rate_limit_state
      TO hexdns_bff_session_runtime
  `);
  const passwordCommand = await adminPool.query(
    "SELECT format('ALTER ROLE hexdns_bff_live PASSWORD %L', $1::text) AS command",
    [runtimePassword],
  );
  await adminPool.query(passwordCommand.rows[0].command);
  await adminPool.query("GRANT hexdns_bff_session_runtime TO hexdns_bff_live");
}

async function waitForManager() {
  const deadline = Date.now() + 120_000;
  while (Date.now() < deadline) {
    try {
      const response = await rawManagerRequest("/readyz", {}, true, 5_000);
      if (response.status === 200) return;
    } catch {
      // The bounded startup window permits connection failures.
    }
    await new Promise((resolve) => setTimeout(resolve, 1_000));
  }
  throw new Error("Manager did not become ready");
}

async function managerRequest(path, options = {}) {
  const headers = {
    Accept: "application/json",
    ...options.headers,
  };
  let body;
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.body);
  }
  const response = await rawManagerRequest(
    path,
    { method: options.method ?? "GET", headers, body },
    true,
    15_000,
  );
  assert.equal(response.status, options.expectedStatus);
  return JSON.parse(response.body);
}

function managerRequestWithoutClientCertificate(path) {
  return rawManagerRequest(path, {}, false, 5_000);
}

function rawManagerRequest(path, options, withClientCertificate, timeoutMs) {
  const body = options.body === undefined ? undefined : Buffer.from(options.body, "utf8");
  const headers = { ...options.headers };
  if (body) headers["content-length"] = String(body.byteLength);
  return new Promise((resolve, reject) => {
    const request = httpsRequest(
      new URL(path, managerBaseUrl),
      {
        method: options.method ?? "GET",
        headers,
        ca: managerCA,
        cert: withClientCertificate ? managerClientCertificate : undefined,
        key: withClientCertificate ? managerClientKey : undefined,
        rejectUnauthorized: true,
      },
      (response) => {
        const chunks = [];
        let size = 0;
        response.on("data", (chunk) => {
          size += chunk.byteLength;
          if (size > 1024 * 1024) {
            request.destroy(new Error("Manager response exceeded the setup limit"));
            return;
          }
          chunks.push(chunk);
        });
        response.on("end", () => {
          resolve({
            status: response.statusCode ?? 502,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    request.setTimeout(timeoutMs, () => request.destroy(new Error("Manager request timed out")));
    request.on("error", reject);
    request.end(body);
  });
}

function requiredEnvironment(name) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} is required`);
  return value;
}
