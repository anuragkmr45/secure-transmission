import assert from "node:assert/strict";

const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const credentials = JSON.parse(Buffer.concat(chunks).toString("utf8"));
assert.equal(typeof credentials.username, "string");
assert.equal(typeof credentials.password, "string");
assert.equal(typeof credentials.replacementPassword, "string");
assert.match(credentials.username, /^b0035-[a-z0-9-]{1,80}$/);
assert.ok(credentials.password.length >= 20);
assert.ok(credentials.replacementPassword.length >= 20);
assert.notEqual(credentials.replacementPassword, credentials.password);

const managerURL = "http://manager-api:8080";

async function request(method, path, { token, idempotencyKey, body } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (idempotencyKey) headers["Idempotency-Key"] = idempotencyKey;
  const options = { method, headers, signal: AbortSignal.timeout(10_000) };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(`${managerURL}${path}`, options);
  const text = await response.text();
  let envelope;
  try {
    envelope = JSON.parse(text);
  } catch {
    throw new Error(`Manager returned non-JSON status ${response.status}`);
  }
  return { response, envelope };
}

function expectStatus(result, status, label) {
  assert.equal(result.response.status, status, `${label} status`);
  assert.equal(result.envelope?.meta?.requestId?.length > 0, true, `${label} request ID`);
}

function firstErrorCode(result) {
  return result.envelope?.errors?.[0]?.code;
}

const bootstrap = await request("POST", "/api/v1/auth/bootstrap", {
  idempotencyKey: "b0035-bootstrap-0001",
  body: {
    username: credentials.username,
    password: credentials.password,
    displayName: "B0035 QA Administrator",
  },
});
expectStatus(bootstrap, 201, "bootstrap");

async function login() {
  const result = await request("POST", "/api/v1/auth/login", {
    body: { username: credentials.username, password: credentials.password },
  });
  expectStatus(result, 200, "login");
  assert.match(result.envelope?.data?.token ?? "", /^hexdns_sess_[a-f0-9]{64}$/);
  return result.envelope.data.token;
}

const firstToken = await login();
const firstZone = await request("POST", "/api/v1/zones", {
  token: firstToken,
  idempotencyKey: "b0035-zone-first-0001",
  body: { name: "first.action-auth.internal", type: "primary", defaultTtl: 300, owner: "b0035-qa" },
});
expectStatus(firstZone, 201, "fresh first mutation");

await new Promise((resolve) => setTimeout(resolve, 2_500));

const safeRead = await request("GET", "/api/v1/auth/me", { token: firstToken });
expectStatus(safeRead, 200, "stale safe read");

const staleMutation = await request("POST", "/api/v1/zones", {
  token: firstToken,
  idempotencyKey: "b0035-zone-stale-0001",
  body: { name: "stale.action-auth.internal", type: "primary", defaultTtl: 300, owner: "must-not-persist" },
});
expectStatus(staleMutation, 428, "stale mutation");
assert.equal(firstErrorCode(staleMutation), "ACTION_REAUTHENTICATION_REQUIRED");
assert.equal(staleMutation.response.headers.get("cache-control"), "no-store");

const afterDenial = await request("GET", "/api/v1/zones", { token: firstToken });
expectStatus(afterDenial, 200, "zone read after stale denial");
assert.equal(afterDenial.envelope?.data?.length, 1, "stale mutation must not persist");
assert.equal(afterDenial.envelope.data[0].name, "first.action-auth.internal");

const stalePasswordChange = await request("POST", "/api/v1/auth/change-password", {
  token: firstToken,
  idempotencyKey: "b0035-password-stale-0001",
  body: { currentPassword: credentials.password, newPassword: credentials.replacementPassword },
});
expectStatus(stalePasswordChange, 428, "stale password change");
assert.equal(firstErrorCode(stalePasswordChange), "ACTION_REAUTHENTICATION_REQUIRED");
assert.equal(stalePasswordChange.response.headers.get("cache-control"), "no-store");

const secondToken = await login();
assert.notEqual(secondToken, firstToken, "full login must issue a different session token");
const deliberateRetry = await request("POST", "/api/v1/zones", {
  token: secondToken,
  idempotencyKey: "b0035-zone-retry-0001",
  body: { name: "second.action-auth.internal", type: "primary", defaultTtl: 300, owner: "b0035-qa" },
});
expectStatus(deliberateRetry, 201, "deliberate retry after full login");

const oldSessionRetry = await request("POST", "/api/v1/zones", {
  token: firstToken,
  idempotencyKey: "b0035-zone-old-session-0001",
  body: { name: "old-session.action-auth.internal", type: "primary", defaultTtl: 300, owner: "must-not-persist" },
});
expectStatus(oldSessionRetry, 428, "old session remains stale");
assert.equal(firstErrorCode(oldSessionRetry), "ACTION_REAUTHENTICATION_REQUIRED");

const finalZones = await request("GET", "/api/v1/zones", { token: secondToken });
expectStatus(finalZones, 200, "final zone read");
assert.deepEqual(
  finalZones.envelope.data.map((zone) => zone.name).sort(),
  ["first.action-auth.internal", "second.action-auth.internal"],
  "only fresh mutations persist",
);

const authEvents = await request("GET", "/api/v1/security/auth-events", { token: secondToken });
expectStatus(authEvents, 200, "authentication event read");
const denials = authEvents.envelope.data.filter(
  (event) =>
    event.action === "authn.action_reauthentication_required" &&
    event.errorCode === "ACTION_REAUTHENTICATION_REQUIRED" &&
    event.result === "denied",
);
assert.equal(denials.length, 3, "each stale direct action has one denial audit");

expectStatus(await request("POST", "/api/v1/auth/logout", { token: secondToken }), 200, "new session logout");
expectStatus(await request("POST", "/api/v1/auth/logout", { token: firstToken }), 200, "stale session logout");

process.stdout.write(
  `${JSON.stringify({
    schemaVersion: 1,
    status: "pass",
    freshMutationStatus: firstZone.response.status,
    staleMutationStatus: staleMutation.response.status,
    stalePasswordChangeStatus: stalePasswordChange.response.status,
    safeReadStatus: safeRead.response.status,
    deliberateRetryStatus: deliberateRetry.response.status,
    oldSessionRetryStatus: oldSessionRetry.response.status,
    persistedZoneCount: finalZones.envelope.data.length,
    denialAuditCount: denials.length,
    sensitiveOutputExposure: false,
    automaticReplay: false,
  })}\n`,
);
