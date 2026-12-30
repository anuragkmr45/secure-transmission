#!/usr/bin/env node
import http from "node:http";
import { createServer } from "../../services/api/server.js";

const PORT = Number(process.env.HEXSHIELD_CP4_DASHBOARD_PORT ?? 18082);

const server = await createServer({
  pool: createFakePool(),
  migrate: false,
  env: {
    HEXSHIELD_AUTH_MODE: "fixture",
    HEXSHIELD_AUTH_REQUIRED: "true",
    HEXSHIELD_AUTH_FIXTURE_LAB: "true",
    HEXSHIELD_DEPLOYMENT_PROFILE: "lab",
    HEXSHIELD_API_BIND_HOST: "127.0.0.1",
    HEXSHIELD_POLICY_MODE: "fixture",
    HEXSHIELD_POLICY_REQUIRED: "true",
  },
});

await new Promise((resolve) => server.listen(PORT, "127.0.0.1", resolve));

if (process.argv.includes("--serve")) {
  console.log(JSON.stringify({
    ok: true,
    mode: "SERVE",
    url: `http://127.0.0.1:${PORT}/dashboard`,
    login_url: `http://127.0.0.1:${PORT}/api/v1/auth/fixture-login`,
    contains_live_opa_evidence: false,
    contains_live_keycloak_evidence: false,
  }));
} else {
  try {
    const login = await httpJson("POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak:operator",
      roles: ["operator"],
      mfa_level: "mfa",
      device_id: "player-001",
      device_managed: true,
    });
    const cookie = login.headers["set-cookie"].map((value) => value.split(";")[0]).join("; ");
    const audit = await httpJson("GET", "/api/v1/policies/audit", undefined, { cookie });
    const identity = await httpJson("GET", "/api/v1/identity/summary", undefined, { cookie });
    const dashboard = await httpText("/dashboard", { cookie });
    const passed = login.statusCode === 201 &&
      audit.statusCode === 200 &&
      identity.statusCode === 200 &&
      dashboard.statusCode === 200 &&
      audit.body.policy_audit.active_bundle.bundle_version === "fixture-policy-v1" &&
      dashboard.body.includes("Access policy runtime") &&
      dashboard.body.includes("User and device runtime state") &&
      dashboard.body.includes("fixture-policy-v1") &&
      dashboard.body.includes("Persisted bundle") &&
      dashboard.body.includes("Policy decisions") &&
      dashboard.body.includes("Managed device sessions") &&
      dashboard.body.includes("action=\"/dashboard/identity/sessions/revoke\"") &&
      dashboard.body.includes("name=\"idempotency_key\"") &&
      dashboard.body.includes("name=\"confirm_revoke\"") &&
      !/PRIVATE KEY|Authorization|Bearer|client_secret/i.test(dashboard.body);
    console.log(JSON.stringify({
      ok: passed,
      mode: "HTTP_SMOKE",
      dashboard_status: dashboard.statusCode,
      identity_status: identity.statusCode,
      policy_audit_status: audit.statusCode,
      policy_version_visible: dashboard.body.includes("fixture-policy-v1"),
      policy_bundle_persisted: audit.body.policy_audit.active_bundle.bundle_version === "fixture-policy-v1",
      policy_decisions_recorded: audit.body.policy_audit.decision_summary.total_decisions > 0,
      device_counts_visible: dashboard.body.includes("Managed device sessions"),
      session_revoke_form_visible: dashboard.body.includes("action=\"/dashboard/identity/sessions/revoke\""),
      session_revoke_idempotency_present: dashboard.body.includes("name=\"idempotency_key\""),
      session_revoke_confirmation_present: dashboard.body.includes("name=\"confirm_revoke\""),
      contains_live_opa_evidence: false,
      contains_live_keycloak_evidence: false,
      qa_full_claimed: false,
    }, null, 2));
    process.exitCode = passed ? 0 : 1;
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

function createFakePool() {
  const sessions = new Map();
  const policyBundles = [];
  const policyDecisions = [];
  return {
    async query(sql, params = []) {
      if (sql.includes("INSERT INTO policy_bundle_versions")) {
        const row = {
          bundle_version: params[0],
          key_id: params[1],
          digest: params[2],
          status: "ACCEPTED",
          reason: "ACCEPTED",
          issued_at: params[3],
          expires_at: params[4],
          source: params[5],
          contains_live_opa_evidence: params[6],
          accepted_at: params[7],
          created_at: new Date().toISOString(),
        };
        const index = policyBundles.findIndex((bundle) => bundle.digest === row.digest);
        if (index >= 0) {
          policyBundles[index] = row;
        } else {
          policyBundles.push(row);
        }
        return { rowCount: 1, rows: [row] };
      }
      if (sql.includes("INSERT INTO policy_decision_events")) {
        const row = {
          session_id: params[0],
          user_id: params[1],
          allowed: params[2],
          reason: params[3],
          bundle_version: params[4],
          policy_digest: params[5],
          decision_context: params[6],
          created_at: new Date().toISOString(),
        };
        policyDecisions.push(row);
        return { rowCount: 1, rows: [row] };
      }
      if (sql.includes("FROM policy_bundle_versions")) {
        return { rowCount: policyBundles.length ? 1 : 0, rows: policyBundles.slice(-1) };
      }
      if (sql.includes("total_decisions") && sql.includes("FROM policy_decision_events")) {
        return {
          rowCount: 1,
          rows: [{
            total_decisions: policyDecisions.length,
            allowed_decisions: policyDecisions.filter((decision) => decision.allowed === true).length,
            denied_decisions: policyDecisions.filter((decision) => decision.allowed === false).length,
          }],
        };
      }
      if (sql.includes("FROM policy_decision_events")) {
        return { rowCount: policyDecisions.length, rows: [...policyDecisions].reverse().slice(0, params[0] ?? 10) };
      }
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
          authorization_context: JSON.parse(params[11]),
          last_seen_at: params[12],
          idle_timeout_seconds: params[13],
          oidc_sid: params[14] ?? null,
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
      if (sql.includes("UPDATE bff_sessions") && sql.includes("SET last_seen_at")) {
        const row = sessions.get(params[0]);
        const now = new Date(params[1]);
        if (row && !row.revoked_at && new Date(row.expires_at) > now) {
          const lastSeen = new Date(row.last_seen_at ?? row.created_at);
          if (new Date(lastSeen.getTime() + row.idle_timeout_seconds * 1000) > now) {
            row.last_seen_at = now.toISOString();
            return { rowCount: 1, rows: [{ id: row.id, last_seen_at: row.last_seen_at }] };
          }
        }
        return { rowCount: 0, rows: [] };
      }
      if (sql.includes("FROM bff_sessions")) {
        const rows = [...sessions.values()];
        return {
          rowCount: 1,
          rows: [{
            total_sessions: rows.length,
            active_sessions: rows.filter((row) => !row.revoked_at && new Date(row.expires_at) > new Date()).length,
            revoked_sessions: rows.filter((row) => row.revoked_at).length,
            expired_sessions: rows.filter((row) => !row.revoked_at && new Date(row.expires_at) <= new Date()).length,
            managed_device_sessions: rows.filter((row) => row.device_managed === true).length,
            revoked_device_sessions: rows.filter((row) => row.device_revoked === true).length,
          }],
        };
      }
      if (sql.includes("INSERT INTO bff_session_events")) {
        return { rowCount: 1, rows: [] };
      }
      if (sql.includes("SELECT * FROM applications ORDER BY created_at DESC")) {
        return { rowCount: 0, rows: [] };
      }
      return { rowCount: 0, rows: [] };
    },
  };
}

function httpJson(method, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
    const request = http.request({
      method,
      hostname: "127.0.0.1",
      port: PORT,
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

function httpText(path, headers = {}) {
  return new Promise((resolve, reject) => {
    const request = http.request({
      method: "GET",
      hostname: "127.0.0.1",
      port: PORT,
      path,
      headers,
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      resolve({
        statusCode: response.statusCode,
        headers: response.headers,
        body: Buffer.concat(chunks).toString("utf8"),
      });
    });
    request.on("error", reject);
    request.end();
  });
}
