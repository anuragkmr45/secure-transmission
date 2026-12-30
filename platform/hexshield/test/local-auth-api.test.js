import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";

import { createServer } from "../services/api/server.js";

test("API local login creates a protected BFF session without exposing password material", async () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "hexshield-local-auth-api-"));
  const passwordFile = path.join(tempDir, "admin-password");
  const dns01TokenFile = path.join(tempDir, "hexdns-dns01-token");
  const applicationRecordTokenFile = path.join(tempDir, "hexdns-application-record-token");
  fs.writeFileSync(passwordFile, "CorrectHorseBatteryStaple1!\n", { mode: 0o600 });
  const pool = createLocalAuthApiPool();
  const server = await createServer({
    pool,
    migrate: false,
    env: {
      HEXSHIELD_AUTH_MODE: "local",
      HEXSHIELD_LOCAL_ADMIN_EMAIL: "admin@example.test",
      HEXSHIELD_LOCAL_ADMIN_PASSWORD_FILE: passwordFile,
      HEXSHIELD_HEXDNS_DNS01_MANAGER_URL: "http://hexdns.test:5173",
      HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE: dns01TokenFile,
      HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL: "http://hexdns.test:5173",
      HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE: applicationRecordTokenFile,
    },
  });
  await listenOnRandomPort(server);
  try {
    const port = server.address().port;
    const rejected = await httpJson(port, "POST", "/api/v1/auth/local-login", {
      username: "admin@example.test",
      password: "CorrectHorseBatteryStaple2!",
    });
    assert.equal(rejected.statusCode, 401);
    assert.doesNotMatch(JSON.stringify(rejected.body), /CorrectHorseBatteryStaple|password_hash/i);

    const login = await httpJson(port, "POST", "/api/v1/auth/local-login", {
      username: "admin@example.test",
      password: "CorrectHorseBatteryStaple1!",
    });
    assert.equal(login.statusCode, 201);
    assert.equal(login.body.session.user_id, "admin@example.test");
    assert.deepEqual(login.body.session.roles, ["admin"]);
    assert.equal(typeof login.body.csrf_token, "string");
    assert.doesNotMatch(JSON.stringify(login.body), /CorrectHorseBatteryStaple|password_hash|PRIVATE KEY|Authorization|Bearer/i);

    const cookie = login.headers["set-cookie"].map((value) => value.split(";", 1)[0]).join("; ");
    const applications = await httpJson(port, "GET", "/api/v1/applications", undefined, { cookie });
    assert.equal(applications.statusCode, 200);
    assert.deepEqual(applications.body.applications, []);
    const identity = await httpJson(port, "GET", "/api/v1/identity/summary", undefined, { cookie });
    assert.equal(identity.statusCode, 200);
    assert.equal(identity.body.identity.local_users.available, true);
    assert.equal(identity.body.identity.local_users.total_users, 1);
    assert.equal(identity.body.identity.local_users.enabled_users, 1);
    assert.deepEqual(identity.body.identity.local_users.users[0].roles, ["admin"]);
    assert.equal(identity.body.identity.local_users.users[0].username, "admin@example.test");
    assert.equal(identity.body.identity.local_users.users[0].display_name, "HexShield Admin");
    const access = await httpText(port, "GET", "/dashboard/access", { cookie });
    assert.equal(access.statusCode, 200);
    assert.match(access.body, /Local admin users/);
    assert.match(access.body, /admin@example\.test/);
    assert.match(access.body, /HexShield Admin/);
    assert.match(access.body, /Enabled/);
    const hexdnsIntegration = await httpText(port, "GET", "/dashboard/integrations/hexdns", { cookie });
    assert.equal(hexdnsIntegration.statusCode, 200);
    assert.match(hexdnsIntegration.body, /HexDNS Integration/);
    assert.match(hexdnsIntegration.body, /Save DNS-01 token/);
    assert.doesNotMatch(hexdnsIntegration.body, /hexshield-local-auth-api-|hexdns-dns01-token|hexdns-application-record-token/);
    const missingCsrf = await httpFormText(port, "POST", "/dashboard/integrations/hexdns/credentials", {
      kind: "dns01",
      token: "fixture-dashboard-dns01-credential",
    }, { cookie });
    assert.equal(missingCsrf.statusCode, 403);
    const savedDns01 = await httpFormText(port, "POST", "/dashboard/integrations/hexdns/credentials", {
      csrf_token: login.body.csrf_token,
      kind: "dns01",
      token: "fixture-dashboard-dns01-credential",
    }, { cookie });
    assert.equal(savedDns01.statusCode, 200, savedDns01.body);
    assert.match(savedDns01.body, /HexDNS credential saved/);
    assert.equal(fs.statSync(dns01TokenFile).mode & 0o777, 0o600);
    assert.doesNotMatch(savedDns01.body, /fixture-dashboard-dns01-credential/);
    const created = await httpFormText(port, "POST", "/dashboard/identity/local-users", {
      csrf_token: login.body.csrf_token,
      idempotency_key: "local-user-create-operator-0001",
      operation: "create",
      username: "operator@example.test",
      display_name: "Operations User",
      password: "SecondCorrectHorse1!",
      roles: "operator",
      mfa_level: "step_up",
    }, { cookie });
    assert.equal(created.statusCode, 200, created.body);
    assert.match(created.body, /Local user operator@example\.test created\./);
    const afterCreate = await httpJson(port, "GET", "/api/v1/identity/summary", undefined, { cookie });
    assert.equal(afterCreate.body.identity.local_users.total_users, 2);
    assert.equal(afterCreate.body.identity.local_users.enabled_users, 2);
    assert.equal(afterCreate.body.identity.local_users.users.some((user) => user.username === "operator@example.test" && user.roles.includes("operator")), true);
    const disabled = await httpFormText(port, "POST", "/dashboard/identity/local-users", {
      csrf_token: login.body.csrf_token,
      idempotency_key: "local-user-disable-operator-0001",
      operation: "disable",
      username: "operator@example.test",
      reason: "operator local account cleanup",
      confirm_disable: "yes",
    }, { cookie });
    assert.equal(disabled.statusCode, 200);
    assert.match(disabled.body, /Local user operator@example\.test disabled\./);
    const afterDisable = await httpJson(port, "GET", "/api/v1/identity/summary", undefined, { cookie });
    assert.equal(afterDisable.body.identity.local_users.total_users, 2);
    assert.equal(afterDisable.body.identity.local_users.enabled_users, 1);
    assert.equal(afterDisable.body.identity.local_users.disabled_users, 1);
    assert.equal(afterDisable.body.identity.local_users.users.find((user) => user.username === "operator@example.test").disabled, true);
    assert.equal(pool.auditEvents.some((event) => event.action === "identity.local_login"), true);
    assert.equal(pool.auditEvents.some((event) => event.action === "identity.local_login_rejected"), true);
    assert.equal(pool.auditEvents.some((event) => event.action === "identity.local_user_created"), true);
    assert.equal(pool.auditEvents.some((event) => event.action === "identity.local_user_disabled"), true);
    assert.doesNotMatch(JSON.stringify({
      identity,
      created: created.body,
      disabled: disabled.body,
      hexdnsIntegration: hexdnsIntegration.body,
      savedDns01: savedDns01.body,
      afterDisable,
      access: access.body,
      auditEvents: pool.auditEvents,
    }), /CorrectHorseBatteryStaple|SecondCorrectHorse|fixture-dashboard-dns01-credential|password_hash|PRIVATE KEY|Authorization|Bearer/i);
  } finally {
    await closeServer(server);
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

function createLocalAuthApiPool() {
  const users = [];
  const sessions = new Map();
  const idempotency = new Map();
  const auditEvents = [];
  const sessionEvents = [];
  return {
    users,
    auditEvents,
    async query(sql, params = []) {
      if (sql.startsWith("UPDATE restore_sessions")) {
        return { rowCount: 0, rows: [] };
      }
      if (sql.includes("FROM restore_guard")) {
        return { rowCount: 1, rows: [{ restore_required: false, backup_id: null, reconciled_checkpoint_digest: null }] };
      }
      if (sql.includes("FROM restore_sessions session")) {
        return { rowCount: 0, rows: [] };
      }
      if (sql.includes("SELECT id") && sql.includes("FROM local_admin_users") && !sql.includes("password_hash")) {
        const username = params[0];
        const rows = users.filter((user) => user.username === username || user.email === username).map((user) => ({ id: user.id }));
        return { rowCount: rows.length, rows };
      }
      if (sql.includes("total_users") && sql.includes("FROM local_admin_users")) {
        return {
          rowCount: 1,
          rows: [{
            total_users: users.length,
            enabled_users: users.filter((user) => !user.disabled_at).length,
            disabled_users: users.filter((user) => user.disabled_at).length,
          }],
        };
      }
      if (sql.includes("SELECT username, display_name, roles, mfa_level")) {
        return {
          rowCount: users.length,
          rows: users.map((user) => ({
            username: user.username,
            display_name: user.display_name,
            roles: user.roles,
            mfa_level: user.mfa_level,
            disabled: Boolean(user.disabled_at),
            last_login_at: user.last_login_at,
            created_at: user.created_at,
          })),
        };
      }
      if (sql.startsWith("INSERT INTO local_admin_users")) {
        const row = {
          id: `11111111-1111-4111-8111-${String(users.length + 1).padStart(12, "0")}`,
          username: params[0],
          email: params[1],
          display_name: params[2],
          password_hash: params[3],
          roles: JSON.parse(params[4]),
          mfa_level: params[5] ?? "step_up",
          disabled_at: null,
          last_login_at: null,
          created_at: "2026-08-09T00:00:00.000Z",
        };
        users.push(row);
        return { rowCount: 1, rows: [{ ...row, disabled: false }] };
      }
      if (sql.includes("SELECT id, username, email, display_name, password_hash")) {
        const username = params[0];
        const rows = users.filter((user) => user.username === username || user.email === username);
        return { rowCount: rows.length, rows };
      }
      if (sql.startsWith("UPDATE local_admin_users") && sql.includes("RETURNING username")) {
        const username = params[0];
        const disabled = params[1] === true;
        const user = users.find((entry) => entry.username === username || entry.email === username);
        if (!user) {
          return { rowCount: 0, rows: [] };
        }
        user.disabled_at = disabled ? "2026-08-09T00:01:00.000Z" : null;
        return { rowCount: 1, rows: [{ ...user, disabled }] };
      }
      if (sql.startsWith("UPDATE local_admin_users")) {
        const user = users.find((entry) => entry.id === params[0]);
        if (user) {
          user.last_login_at = "now";
        }
        return { rowCount: 1, rows: [] };
      }
      if (sql.includes("SELECT request_hash, response_body, status_code FROM idempotency_keys")) {
        const row = idempotency.get(params[0]);
        return row ? { rowCount: 1, rows: [row] } : { rowCount: 0, rows: [] };
      }
      if (sql.includes("INSERT INTO idempotency_keys")) {
        idempotency.set(params[0], {
          request_hash: params[1],
          response_body: params[2],
          status_code: params[3],
        });
        return { rowCount: 1, rows: [] };
      }
      if (sql.startsWith("INSERT INTO bff_sessions")) {
        const now = new Date("2026-08-09T00:00:00.000Z").toISOString();
        const row = {
          id: params[0],
          user_id: params[1],
          oidc_subject: params[2],
          roles: JSON.parse(params[3]),
          mfa_level: params[4],
          created_at: now,
          expires_at: params[6],
          revoked_at: null,
          step_up_expires_at: params[7],
          device_id: params[8],
          device_managed: params[9],
          device_revoked: params[10],
          authorization_context: JSON.parse(params[11]),
          last_seen_at: params[12],
          idle_timeout_seconds: params[13],
          oidc_sid: params[14],
          csrf_token_hash: params[5],
        };
        sessions.set(row.id, row);
        return { rowCount: 1, rows: [row] };
      }
      if (sql.includes("INSERT INTO bff_session_events")) {
        sessionEvents.push({ session_id: params[0], event_type: params[1], details: params[2] });
        return { rowCount: 1, rows: [] };
      }
      if (sql.includes("INSERT INTO audit_events")) {
        auditEvents.push({ action: params[0], actor: params[1], correlation_id: params[2], details: params[3] });
        return { rowCount: 1, rows: [] };
      }
      if (sql.includes("FROM bff_sessions") && sql.includes("WHERE id = $1")) {
        const row = sessions.get(params[0]);
        return row ? { rowCount: 1, rows: [row] } : { rowCount: 0, rows: [] };
      }
      if (sql.startsWith("UPDATE bff_sessions")) {
        const row = sessions.get(params[0]);
        return row ? { rowCount: 1, rows: [{ id: row.id }] } : { rowCount: 0, rows: [] };
      }
      if (sql.includes("FROM applications")) {
        return { rowCount: 0, rows: [] };
      }
      throw new Error(`unexpected SQL: ${sql}`);
    },
  };
}

function httpFormText(port, method, requestPath, fields = {}, headers = {}) {
  const payload = Buffer.from(new URLSearchParams(fields).toString());
  return new Promise((resolve, reject) => {
    const request = http.request({
      host: "127.0.0.1",
      port,
      method,
      path: requestPath,
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "content-length": payload.length,
        ...headers,
      },
    }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => {
        resolve({
          statusCode: response.statusCode,
          headers: response.headers,
          body: Buffer.concat(chunks).toString("utf8"),
        });
      });
    });
    request.on("error", reject);
    request.write(payload);
    request.end();
  });
}

function listenOnRandomPort(server) {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
}

function closeServer(server) {
  return new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
}

function httpJson(port, method, requestPath, body, headers = {}) {
  const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
  return new Promise((resolve, reject) => {
    const request = http.request({
      host: "127.0.0.1",
      port,
      method,
      path: requestPath,
      headers: {
        ...(payload ? { "content-type": "application/json", "content-length": payload.length } : {}),
        ...headers,
      },
    }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve({
          statusCode: response.statusCode,
          headers: response.headers,
          body: text ? JSON.parse(text) : null,
        });
      });
    });
    request.on("error", reject);
    if (payload) {
      request.write(payload);
    }
    request.end();
  });
}

function httpText(port, method, requestPath, headers = {}) {
  return new Promise((resolve, reject) => {
    const request = http.request({
      host: "127.0.0.1",
      port,
      method,
      path: requestPath,
      headers,
    }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => {
        resolve({
          statusCode: response.statusCode,
          headers: response.headers,
          body: Buffer.concat(chunks).toString("utf8"),
        });
      });
    });
    request.on("error", reject);
    request.end();
  });
}
