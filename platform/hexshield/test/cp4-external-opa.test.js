import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import { normalizeExternalOpaConfig } from "../internal/policy/opa-decision-client.js";
import { createServer } from "../services/api/server.js";

const POLICY_DIGEST = "a".repeat(64);

test("external OPA policy mode requires HTTPS mTLS configuration", () => {
  assert.equal(normalizeExternalOpaConfig({ HEXSHIELD_OPA_DECISION_URL: "http://127.0.0.1/v1/data/hexshield/authz/allow" }).error, "external OPA decision URL must use HTTPS");
  assert.equal(normalizeExternalOpaConfig({ HEXSHIELD_OPA_DECISION_URL: "https://user:pass@opa.local/v1/data/hexshield/authz/allow" }).error, "external OPA decision URL must not include credentials");
  assert.equal(normalizeExternalOpaConfig({ HEXSHIELD_OPA_DECISION_URL: "https://opa.local/v1/data/hexshield/authz/allow?token=opaque#decision" }).error, "external OPA decision URL must not include query or fragment");
  assert.equal(normalizeExternalOpaConfig({ HEXSHIELD_OPA_DECISION_URL: "https://opa.local/v1/data/hexshield/authz/allow" }).error, "external OPA mTLS files are required");
  assert.equal(normalizeExternalOpaConfig({
    HEXSHIELD_OPA_DECISION_URLS: [
      "https://opa-1.local/v1/data/hexshield/authz/allow",
      "http://opa-2.local/v1/data/hexshield/authz/allow",
    ].join(","),
  }).error, "external OPA decision URL must use HTTPS");
  assert.equal(normalizeExternalOpaConfig({
    HEXSHIELD_OPA_DECISION_URLS: Array.from({ length: 6 }, (_, index) => `https://opa-${index}.local/v1/data/hexshield/authz/allow`).join(","),
  }).error, "external OPA decision URL count exceeds the maximum");
});

test("external OPA policy gate allows authenticated mTLS decision and exposes safe runtime state", async (t) => {
  const material = await testMtlsMaterial(t);
  if (!material) {
    return;
  }
  const observedInputs = [];
  const opa = await startOpaServer(material, async ({ request, body }) => {
    assert.equal(request.client.authorized, true);
    observedInputs.push(body.input);
    return {
      result: {
        allow: true,
        reason: "OPA_DECISION_AUTHORIZED",
        bundle_version: "external-opa-v1",
        policy_digest: POLICY_DIGEST,
      },
    };
  });
  const api = await startApi(material, opa.url);
  try {
    const workloadIdentity = "spiffe://hexshield.test/ns/platform/sa/operator";
    const login = await fixtureLogin(api.port, {
      roles: ["operator"],
      mfa_level: "mfa",
      device_managed: true,
      workload_identity: workloadIdentity,
    });
    const cookie = cookieHeader(login);
    const apps = await httpJson(api.port, "GET", "/api/v1/applications", undefined, { cookie });
    const policy = await httpJson(api.port, "GET", "/api/v1/policies/runtime", undefined, { cookie });
    const audit = await httpJson(api.port, "GET", "/api/v1/policies/audit", undefined, { cookie });

    assert.equal(apps.statusCode, 200);
    assert.deepEqual(apps.body.applications, []);
    assert.equal(policy.statusCode, 200);
    assert.equal(policy.body.policy.mode, "opa");
    assert.equal(policy.body.policy.active, null);
    assert.equal(policy.body.policy.contains_live_opa_evidence, false);
    assert.equal(policy.body.policy.contains_external_opa_runtime_evidence, true);
    assert.equal(policy.body.policy.external_decision.mtls_required, true);
    assert.match(policy.body.policy.external_decision.endpoint, /^https:\/\/127\.0\.0\.1:\d+\/v1\/data\/hexshield\/authz\/allow$/);
    assert.equal(audit.statusCode, 200);
    assert.ok(audit.body.policy_audit.decision_summary.allowed_decisions >= 3);
    assert.ok(observedInputs.some((input) => input.action === "applications.read" && input.route === "/api/v1/applications"));
    assert.ok(observedInputs.some((input) => input.action === "policy.read" && input.route === "/api/v1/policies/runtime"));
    assert.ok(observedInputs.some((input) => input.action === "policy.audit.read" && input.route === "/api/v1/policies/audit"));
    for (const input of observedInputs) {
      assert.deepEqual(input.roles, ["operator"]);
      assert.deepEqual(input.effective_roles, ["operator", "viewer"]);
      assert.equal(input.mfa_level, "mfa");
      assert.equal(input.device_managed, true);
      assert.equal(input.workload_identity, workloadIdentity);
    }
    assert.doesNotMatch(JSON.stringify({ apps, policy, audit }), /PRIVATE KEY|BEGIN .* KEY|Authorization|Bearer|client_secret|spiffe:\/\/hexshield\.test/i);
  } finally {
    await closeServers(api.server, opa.server);
  }
});

test("external OPA policy gate fails over only for endpoint outage", async (t) => {
  const material = await testMtlsMaterial(t);
  if (!material) {
    return;
  }
  const unavailable = await startOpaServer(material, async () => ({ result: true }));
  const unavailableUrl = unavailable.url;
  await closeServers(unavailable.server);
  const observedInputs = [];
  const secondary = await startOpaServer(material, async ({ body }) => {
    observedInputs.push(body.input);
    return {
      result: {
        allow: true,
        reason: "OPA_DECISION_AUTHORIZED",
        bundle_version: "external-opa-ha-v1",
        policy_digest: POLICY_DIGEST,
      },
    };
  });
  const api = await startApi(material, unavailableUrl, {
    HEXSHIELD_OPA_DECISION_URLS: `${unavailableUrl},${secondary.url}`,
    HEXSHIELD_OPA_TIMEOUT_MS: "100",
  });
  try {
    const login = await fixtureLogin(api.port, { roles: ["operator"], mfa_level: "mfa", device_managed: true });
    const apps = await httpJson(api.port, "GET", "/api/v1/applications", undefined, { cookie: cookieHeader(login) });
    const policy = await httpJson(api.port, "GET", "/api/v1/policies/runtime", undefined, { cookie: cookieHeader(login) });

    assert.equal(apps.statusCode, 200);
    assert.equal(policy.statusCode, 200);
    assert.equal(policy.body.policy.external_decision.endpoint_count, 2);
    assert.deepEqual(policy.body.policy.external_decision.endpoints, [
      unavailableUrl,
      secondary.url,
    ]);
    assert.equal(observedInputs.some((input) => input.action === "applications.read"), true);
    assert.doesNotMatch(JSON.stringify({ apps, policy }), /PRIVATE KEY|BEGIN .* KEY|Authorization|Bearer|client_secret/i);
  } finally {
    await closeServers(api.server, secondary.server);
  }
});

test("external OPA policy gate does not fail over around explicit policy deny", async (t) => {
  const material = await testMtlsMaterial(t);
  if (!material) {
    return;
  }
  let secondaryRequests = 0;
  const primary = await startOpaServer(material, async () => ({
    result: {
      allow: false,
      reason: "OPA_DECISION_DENY",
      bundle_version: "external-opa-deny-v1",
      policy_digest: POLICY_DIGEST,
    },
  }));
  const secondary = await startOpaServer(material, async () => {
    secondaryRequests += 1;
    return {
      result: {
        allow: true,
        reason: "OPA_DECISION_AUTHORIZED",
        bundle_version: "external-opa-bypass-v1",
        policy_digest: POLICY_DIGEST,
      },
    };
  });
  const api = await startApi(material, primary.url, {
    HEXSHIELD_OPA_DECISION_URLS: `${primary.url},${secondary.url}`,
  });
  try {
    const login = await fixtureLogin(api.port, { roles: ["operator"], mfa_level: "mfa", device_managed: true });
    const denied = await httpJson(api.port, "GET", "/api/v1/applications", undefined, { cookie: cookieHeader(login) });

    assert.equal(denied.statusCode, 403);
    assert.equal(denied.body.reason, "OPA_DECISION_DENY");
    assert.equal(secondaryRequests, 0);
    assert.doesNotMatch(JSON.stringify(denied.body), /PRIVATE KEY|BEGIN .* KEY|Authorization|Bearer|client_secret|external-opa-bypass/i);
  } finally {
    await closeServers(api.server, primary.server, secondary.server);
  }
});

test("external OPA policy gate denies false undefined malformed oversize timeout and outage decisions", async (t) => {
  const material = await testMtlsMaterial(t);
  if (!material) {
    return;
  }
  await assertDenied(t, material, async () => ({ result: false }), "OPA_DECISION_DENY");
  await assertDenied(t, material, async () => ({ result: true }), "OPA_DECISION_INCOMPLETE");
  await assertDenied(t, material, async () => ({
    result: { allow: true, bundle_version: "external-opa-v1" },
  }), "OPA_DECISION_INCOMPLETE");
  await assertDenied(t, material, async () => ({}), "OPA_DECISION_UNDEFINED");
  await assertDenied(t, material, async ({ response }) => {
    response.writeHead(200, { "content-type": "application/json" });
    response.end("{");
    return null;
  }, "OPA_DECISION_MALFORMED");
  await assertDenied(t, material, async ({ response }) => {
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ result: "x".repeat(300) }));
    return null;
  }, "OPA_DECISION_OVERSIZE", { HEXSHIELD_OPA_MAX_RESPONSE_BYTES: "256" });
  await assertDenied(t, material, async () => {
    await new Promise((resolve) => setTimeout(resolve, 150));
    return { result: true };
  }, "OPA_DECISION_TIMEOUT", { HEXSHIELD_OPA_TIMEOUT_MS: "25" });

  const opa = await startOpaServer(material, async () => ({ result: true }));
  const api = await startApi(material, opa.url);
  await new Promise((resolve) => opa.server.close(resolve));
  try {
    const login = await fixtureLogin(api.port, { roles: ["operator"], mfa_level: "mfa", device_managed: true });
    const denied = await httpJson(api.port, "GET", "/api/v1/applications", undefined, { cookie: cookieHeader(login) });
    assert.equal(denied.statusCode, 403);
    assert.equal(denied.body.reason, "OPA_DECISION_UNAVAILABLE");
  } finally {
    await closeServers(api.server);
  }
});

async function assertDenied(t, material, handler, reason, envOverrides = {}) {
  const opa = await startOpaServer(material, handler);
  const api = await startApi(material, opa.url, envOverrides);
  try {
    const login = await fixtureLogin(api.port, { roles: ["operator"], mfa_level: "mfa", device_managed: true });
    const denied = await httpJson(api.port, "GET", "/api/v1/applications", undefined, { cookie: cookieHeader(login) });
    assert.equal(denied.statusCode, 403);
    assert.equal(denied.body.error, "access policy denied");
    assert.equal(denied.body.reason, reason);
    assert.doesNotMatch(JSON.stringify(denied.body), /PRIVATE KEY|BEGIN .* KEY|Authorization|Bearer|client_secret/i);
  } finally {
    await closeServers(api.server, opa.server);
  }
}

async function startApi(material, opaUrl, envOverrides = {}) {
  const server = await createServer({
    pool: createRuntimePolicyFakePool(),
    migrate: false,
    env: {
      ...fixtureAuthEnv(),
      HEXSHIELD_POLICY_MODE: "opa",
      HEXSHIELD_POLICY_REQUIRED: "true",
      HEXSHIELD_OPA_DECISION_URL: opaUrl,
      HEXSHIELD_OPA_CA_CERT_FILE: material.caCert,
      HEXSHIELD_OPA_CLIENT_CERT_FILE: material.clientCert,
      HEXSHIELD_OPA_CLIENT_KEY_FILE: material.clientKey,
      ...envOverrides,
    },
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { server, port: server.address().port };
}

async function startOpaServer(material, handler) {
  const server = https.createServer({
    key: readFileSync(material.serverKey),
    cert: readFileSync(material.serverCert),
    ca: readFileSync(material.caCert),
    requestCert: true,
    rejectUnauthorized: true,
  }, async (request, response) => {
    const chunks = [];
    for await (const chunk of request) {
      chunks.push(chunk);
    }
    const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
    const result = await handler({ request, response, body });
    if (result !== null) {
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify(result));
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    server,
    url: `https://127.0.0.1:${server.address().port}/v1/data/hexshield/authz/allow`,
  };
}

async function testMtlsMaterial(t) {
  if (!opensslAvailable()) {
    t.skip("openssl is required for temporary external OPA mTLS material");
    return null;
  }
  const dir = await mkdtemp(join(tmpdir(), "hexshield-external-opa-"));
  t.after(async () => rm(dir, { recursive: true, force: true }));
  const caKey = join(dir, "ca.key");
  const caCert = join(dir, "ca.crt");
  const serverKey = join(dir, "server.key");
  const serverCsr = join(dir, "server.csr");
  const serverCert = join(dir, "server.crt");
  const serverExt = join(dir, "server.ext");
  const clientKey = join(dir, "client.key");
  const clientCsr = join(dir, "client.csr");
  const clientCert = join(dir, "client.crt");
  const clientExt = join(dir, "client.ext");

  await writeFile(serverExt, "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n");
  await writeFile(clientExt, "extendedKeyUsage=clientAuth\n");
  openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", caKey, "-out", caCert, "-subj", "/CN=HexShield Test CA", "-days", "1"]);
  openssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", serverKey, "-out", serverCsr, "-subj", "/CN=127.0.0.1"]);
  openssl(["x509", "-req", "-in", serverCsr, "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-out", serverCert, "-days", "1", "-sha256", "-extfile", serverExt]);
  openssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", clientKey, "-out", clientCsr, "-subj", "/CN=hexshield-api"]);
  openssl(["x509", "-req", "-in", clientCsr, "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-out", clientCert, "-days", "1", "-sha256", "-extfile", clientExt]);
  return { caCert, serverKey, serverCert, clientKey, clientCert };
}

function opensslAvailable() {
  return spawnSync("openssl", ["version"], { stdio: "ignore" }).status === 0;
}

function openssl(args) {
  execFileSync("openssl", args, { stdio: "ignore", timeout: 15000 });
}

async function closeServers(...servers) {
  for (const server of servers.filter(Boolean)) {
    if (server.listening) {
      await new Promise((resolve) => server.close(resolve));
    }
  }
}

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

function createRuntimePolicyFakePool() {
  const sessions = new Map();
  const policyDecisions = [];
  return {
    async query(sql, params = []) {
      if (sql.includes("INSERT INTO policy_decision_events")) {
        policyDecisions.push({ allowed: params[2], reason: params[3] });
        return { rowCount: 1, rows: [] };
      }
      if (sql.includes("INSERT INTO audit_events")) {
        return { rowCount: 1, rows: [] };
      }
      if (sql.includes("FROM policy_bundle_versions")) {
        return { rowCount: 0, rows: [] };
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
        return { rowCount: policyDecisions.length, rows: [] };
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
