import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import { createServer } from "../services/api/server.js";

test("runtime signed policy gate allows compliant BFF session and exposes safe policy state", async () => {
  const server = await createServer({
    pool: createRuntimePolicyFakePool(),
    migrate: false,
    env: {
      ...fixtureAuthEnv(),
      HEXSHIELD_POLICY_MODE: "fixture",
      HEXSHIELD_POLICY_REQUIRED: "true",
    },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const login = await fixtureLogin(port, { roles: ["operator"], mfa_level: "mfa", device_managed: true });
    const cookie = cookieHeader(login);
    const apps = await httpJson(port, "GET", "/api/v1/applications", undefined, { cookie });
    const policy = await httpJson(port, "GET", "/api/v1/policies/runtime", undefined, { cookie });
    const audit = await httpJson(port, "GET", "/api/v1/policies/audit", undefined, { cookie });
    const identity = await httpJson(port, "GET", "/api/v1/identity/summary", undefined, { cookie });
    const dashboard = await httpText(port, "/dashboard", { cookie });

    assert.equal(apps.statusCode, 200);
    assert.deepEqual(apps.body.applications, []);
    assert.equal(apps.body.pagination.has_more, false);
    assert.equal(policy.statusCode, 200);
    assert.equal(policy.body.policy.mode, "fixture");
    assert.equal(policy.body.policy.required, true);
    assert.equal(policy.body.policy.active.version, "fixture-policy-v1");
    assert.match(policy.body.policy.active.digest, /^[a-f0-9]{64}$/);
    assert.equal(policy.body.policy.contains_live_opa_evidence, false);
    assert.doesNotMatch(JSON.stringify(policy.body), /PRIVATE KEY|Authorization|Bearer|client_secret/i);
    assert.equal(audit.statusCode, 200);
    assert.equal(audit.body.policy_audit.active_bundle.bundle_version, "fixture-policy-v1");
    assert.equal(audit.body.policy_audit.contains_live_opa_evidence, false);
    assert.ok(audit.body.policy_audit.decision_summary.total_decisions >= 3);
    assert.ok(audit.body.policy_audit.recent_decisions.length >= 1);
    assert.match(audit.body.policy_audit.recent_decisions[0].user_hash, /^[a-f0-9]{64}$/);
    assert.equal(audit.body.policy_audit.recent_decisions[0].user_id, undefined);
    assert.doesNotMatch(JSON.stringify(audit.body.policy_audit), /operator@example\.test|keycloak:operator/i);
    assert.doesNotMatch(JSON.stringify(audit.body), /PRIVATE KEY|Authorization|Bearer|client_secret/i);
    assert.equal(identity.statusCode, 200);
    assert.equal(identity.body.identity.sessions.total_sessions, 1);
    assert.equal(identity.body.identity.sessions.managed_device_sessions, 1);
    assert.equal(identity.body.identity.policy.persistence.active_bundle.bundle_version, "fixture-policy-v1");
    assert.match(dashboard.body, /Access policy runtime/);
    assert.match(dashboard.body, /fixture-policy-v1/);
    assert.match(dashboard.body, /Persisted bundle/);
    assert.match(dashboard.body, /Policy decisions/);
    assert.match(dashboard.body, /User and device runtime state/);
    assert.match(dashboard.body, /Managed device sessions/);
    assert.doesNotMatch(dashboard.body, /PRIVATE KEY|Authorization|Bearer|client_secret/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("runtime signed policy gate denies missing role and missing MFA", async () => {
  const pool = createRuntimePolicyFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: {
      ...fixtureAuthEnv(),
      HEXSHIELD_POLICY_MODE: "fixture",
      HEXSHIELD_POLICY_REQUIRED: "true",
    },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const viewer = await fixtureLogin(port, { roles: ["viewer"], mfa_level: "mfa", device_managed: true });
    const roleDenied = await httpJson(port, "GET", "/api/v1/applications?access_token=secret-access-token", undefined, {
      cookie: cookieHeader(viewer),
    });
    assert.equal(roleDenied.statusCode, 403);
    assert.equal(roleDenied.body.error, "access policy denied");
    assert.equal(roleDenied.body.reason, "ROLE_MISSING");
    assert.match(roleDenied.body.policy_digest, /^[a-f0-9]{64}$/);
    assert.doesNotMatch(JSON.stringify(roleDenied.body), /secret-access-token|Authorization|Bearer|cookie/i);

    const noMfa = await fixtureLogin(port, { roles: ["operator"], mfa_level: "none", device_managed: true });
    const mfaDenied = await httpJson(port, "GET", "/api/v1/applications", undefined, { cookie: cookieHeader(noMfa) });
    assert.equal(mfaDenied.statusCode, 403);
    assert.equal(mfaDenied.body.reason, "MFA_REQUIRED");

    const deniedDecisions = pool.policyDecisions.filter((decision) => decision.allowed === false);
    assert.equal(deniedDecisions.length, 2);
    assert.equal(deniedDecisions[0].decision_context.route, "GET /api/v1/applications");
    assert.equal(deniedDecisions[0].decision_context.action, "applications.read");
    assert.equal(deniedDecisions[0].decision_context.resource, "application_collection:*");
    assert.match(deniedDecisions[0].user_id, /^[a-f0-9]{64}$/);
    const policyAuditEvents = pool.auditEvents.filter((event) => event.action === "policy.decision_recorded");
    assert.ok(policyAuditEvents.length >= 2);
    assert.equal(policyAuditEvents.at(-2).details.route, "GET /api/v1/applications");
    assert.equal(policyAuditEvents.at(-2).details.reason, "ROLE_MISSING");
    assert.match(policyAuditEvents.at(-2).details.subject_hash, /^[a-f0-9]{64}$/);
    assert.equal(policyAuditEvents.at(-2).actor, "policy-subject");
    assert.equal(policyAuditEvents.at(-1).details.reason, "MFA_REQUIRED");
    assert.doesNotMatch(JSON.stringify([...deniedDecisions, ...policyAuditEvents]), /viewer@example\.test|operator@example\.test|secret-access-token|access_token|__Host-hexshield|Authorization|Bearer|cookie/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("runtime policy gate fails closed when decision persistence fails", async () => {
  const server = await createServer({
    pool: createRuntimePolicyFakePool({ failPolicyDecisions: true }),
    migrate: false,
    env: {
      ...fixtureAuthEnv(),
      HEXSHIELD_POLICY_MODE: "fixture",
      HEXSHIELD_POLICY_REQUIRED: "true",
    },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const viewer = await fixtureLogin(port, { roles: ["viewer"], mfa_level: "mfa", device_managed: true });
    const denied = await httpJson(port, "GET", "/api/v1/applications?access_token=secret-access-token", undefined, {
      cookie: cookieHeader(viewer),
    });
    assert.equal(denied.statusCode, 503);
    assert.equal(denied.body.code, "policy_decision_persistence_failed");
    assert.doesNotMatch(JSON.stringify(denied.body), /secret-access-token|access_token|__Host-hexshield|Authorization|Bearer|cookie/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("runtime signed policy gate denies unmanaged and revoked devices", async () => {
  const server = await createServer({
    pool: createRuntimePolicyFakePool(),
    migrate: false,
    env: {
      ...fixtureAuthEnv(),
      HEXSHIELD_POLICY_MODE: "fixture",
      HEXSHIELD_POLICY_REQUIRED: "true",
    },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const unmanaged = await fixtureLogin(port, { roles: ["operator"], mfa_level: "mfa", device_managed: false });
    const unmanagedDenied = await httpJson(port, "GET", "/api/v1/applications", undefined, { cookie: cookieHeader(unmanaged) });
    assert.equal(unmanagedDenied.statusCode, 403);
    assert.equal(unmanagedDenied.body.reason, "MANAGED_DEVICE_REQUIRED");

    const revoked = await fixtureLogin(port, {
      roles: ["operator"],
      mfa_level: "mfa",
      device_managed: true,
      device_revoked: true,
    });
    const revokedDenied = await httpJson(port, "GET", "/api/v1/applications", undefined, { cookie: cookieHeader(revoked) });
    assert.equal(revokedDenied.statusCode, 403);
    assert.equal(revokedDenied.body.reason, "DEVICE_REVOKED");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("runtime policy cannot be required without auth", async () => {
  await assert.rejects(
    () => createServer({
      pool: createRuntimePolicyFakePool(),
      migrate: false,
      env: {
        HEXSHIELD_AUTH_MODE: "disabled",
        HEXSHIELD_AUTH_REQUIRED: "false",
        HEXSHIELD_AUTH_LAB_OPT_OUT: "true",
        HEXSHIELD_POLICY_MODE: "fixture",
        HEXSHIELD_POLICY_REQUIRED: "true",
      },
    }),
    /policy enforcement requires auth/,
  );
});

function fixtureAuthEnv(overrides = {}) {
  return {
    HEXSHIELD_AUTH_MODE: "fixture",
    HEXSHIELD_AUTH_REQUIRED: "true",
    HEXSHIELD_AUTH_FIXTURE_LAB: "true",
    HEXSHIELD_DEPLOYMENT_PROFILE: "lab",
    HEXSHIELD_API_BIND_HOST: "127.0.0.1",
    ...overrides,
  };
}

function createRuntimePolicyFakePool({ failPolicyDecisions = false } = {}) {
  const sessions = new Map();
  const policyBundles = [];
  const policyDecisions = [];
  const auditEvents = [];
  return {
    policyDecisions,
    auditEvents,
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
          created_at: "2026-07-24T00:05:00.000Z",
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
        if (failPolicyDecisions) {
          throw new Error("fixture policy decision persistence failure");
        }
        const row = {
          session_id: params[0],
          user_id: params[1],
          allowed: params[2],
          reason: params[3],
          bundle_version: params[4],
          policy_digest: params[5],
          decision_context: params[6],
          created_at: "2026-07-24T00:06:00.000Z",
        };
        policyDecisions.push(row);
        return { rowCount: 1, rows: [row] };
      }
      if (sql.includes("INSERT INTO audit_events")) {
        if (sql.includes("policy.decision_recorded")) {
          auditEvents.push({
            action: "policy.decision_recorded",
            actor: params[0],
            correlation_id: params[1],
            details: params[2],
          });
        } else if (sql.includes("policy.bundle_accepted")) {
          auditEvents.push({
            action: "policy.bundle_accepted",
            actor: "api",
            correlation_id: params[0],
            details: params[1],
          });
        } else {
          auditEvents.push({ action: params[0], actor: params[1], correlation_id: params[2], details: params[3] });
        }
        return { rowCount: 1, rows: [] };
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
          created_at: new Date("2026-07-24T00:00:00.000Z").toISOString(),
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
        if (!row) {
          return { rowCount: 0, rows: [] };
        }
        row.last_seen_at = params[1];
        return { rowCount: 1, rows: [{ id: row.id, last_seen_at: row.last_seen_at }] };
      }
      if (sql.includes("FROM bff_sessions")) {
        const rows = [...sessions.values()];
        const now = new Date();
        const isActive = (row) => {
          const lastSeenAt = new Date(row.last_seen_at ?? row.created_at);
          const idleExpiresAt = new Date(lastSeenAt.getTime() + (row.idle_timeout_seconds ?? 1800) * 1000);
          return !row.revoked_at && new Date(row.expires_at) > now && idleExpiresAt > now;
        };
        return {
          rowCount: 1,
          rows: [{
            total_sessions: rows.length,
            active_sessions: rows.filter(isActive).length,
            revoked_sessions: rows.filter((row) => row.revoked_at).length,
            expired_sessions: rows.filter((row) => !row.revoked_at && !isActive(row)).length,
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

async function fixtureLogin(port, body) {
  const response = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    ...body,
  });
  assert.equal(response.statusCode, 201);
  return response;
}

function cookieHeader(response) {
  return response.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");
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

function httpText(port, path, headers = {}) {
  return new Promise((resolve, reject) => {
    const request = http.request({
      method: "GET",
      hostname: "127.0.0.1",
      port,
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
