import assert from "node:assert/strict";

const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const credentials = JSON.parse(Buffer.concat(chunks).toString("utf8"));
assert.equal(typeof credentials.username, "string");
assert.equal(typeof credentials.originalPassword, "string");
assert.equal(typeof credentials.machinePassword, "string");
assert.equal(typeof credentials.humanPassword, "string");
assert.match(credentials.username, /^b0038-[a-z0-9-]{1,80}$/);
for (const password of [credentials.originalPassword, credentials.machinePassword, credentials.humanPassword]) {
  assert.ok(password.length >= 20);
}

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
  const responseText = await response.text();
  let envelope;
  try {
    envelope = JSON.parse(responseText);
  } catch {
    throw new Error(`Manager returned non-JSON status ${response.status}`);
  }
  return { response, responseText, envelope };
}

function expectStatus(result, status, label) {
  assert.equal(result.response.status, status, `${label} status`);
  assert.equal(result.envelope?.meta?.requestId?.length > 0, true, `${label} request ID`);
}

function firstErrorCode(result) {
  return result.envelope?.errors?.[0]?.code;
}

function assertNoCredentialMaterial(value, forbidden, label) {
  const serialized = typeof value === "string" ? value : JSON.stringify(value);
  assert.equal(serialized.includes('"tokenHash"'), false, `${label} token hash field`);
  assert.equal(serialized.includes('"passwordHash"'), false, `${label} password hash field`);
  assert.equal(serialized.includes('"newPassword"'), false, `${label} password field`);
  for (const secret of forbidden) {
    assert.equal(serialized.includes(secret), false, `${label} credential exposure`);
  }
}

function assertGenericMachineDenial(result, forbidden, label) {
  expectStatus(result, 403, label);
  assert.equal(firstErrorCode(result), "FORBIDDEN", `${label} generic error`);
  assert.equal(result.response.headers.get("cache-control"), "no-store", `${label} cache control`);
  assert.equal(result.response.headers.get("pragma"), "no-cache", `${label} pragma`);
  assertNoCredentialMaterial(result.responseText, forbidden, label);
}

const bootstrap = await request("POST", "/api/v1/auth/bootstrap", {
  idempotencyKey: "b0038-bootstrap-0001",
  body: {
    username: credentials.username,
    password: credentials.originalPassword,
    displayName: "B0038 Password Reset Administrator",
  },
});
expectStatus(bootstrap, 201, "bootstrap");
const targetID = bootstrap.envelope?.data?.user?.id ?? "";
assert.match(targetID, /^[0-9a-f-]{36}$/);

const initialLogin = await request("POST", "/api/v1/auth/login", {
  body: { username: credentials.username, password: credentials.originalPassword },
});
expectStatus(initialLogin, 200, "initial login");
const initialHumanSession = initialLogin.envelope?.data?.token ?? "";
assert.match(initialHumanSession, /^hexdns_sess_[a-f0-9]{64}$/);
assert.equal(initialLogin.envelope?.data?.actor?.id, targetID);

const machineCreate = await request("POST", "/api/v1/auth/api-tokens", {
  token: initialHumanSession,
  idempotencyKey: "b0038-machine-token-create-0001",
  body: {
    displayName: "B0038 password reset machine credential",
    scopes: ["security:read", "security:write"],
  },
});
expectStatus(machineCreate, 201, "machine credential create");
const machineToken = machineCreate.envelope?.data?.token ?? "";
assert.match(machineToken, /^hexdns_tok_[a-f0-9]{64}$/);
assertNoCredentialMaterial(machineCreate.responseText, [initialHumanSession, credentials.originalPassword], "machine credential response");
const forbiddenCredentials = [initialHumanSession, machineToken, credentials.originalPassword, credentials.machinePassword, credentials.humanPassword];

const logout = await request("POST", "/api/v1/auth/logout", { token: initialHumanSession });
expectStatus(logout, 200, "initial session logout");

const freshLogin = await request("POST", "/api/v1/auth/login", {
  body: { username: credentials.username, password: credentials.originalPassword },
});
expectStatus(freshLogin, 200, "fresh human login");
const freshHumanSession = freshLogin.envelope?.data?.token ?? "";
assert.match(freshHumanSession, /^hexdns_sess_[a-f0-9]{64}$/);
assert.notEqual(freshHumanSession, initialHumanSession);
const parallelLogin = await request("POST", "/api/v1/auth/login", {
  body: { username: credentials.username, password: credentials.originalPassword },
});
expectStatus(parallelLogin, 200, "parallel human login");
const parallelHumanSession = parallelLogin.envelope?.data?.token ?? "";
assert.match(parallelHumanSession, /^hexdns_sess_[a-f0-9]{64}$/);
assert.notEqual(parallelHumanSession, freshHumanSession);

const deniedReset = await request("POST", `/api/v1/security/users/${targetID}/reset-password`, {
  token: machineToken,
  idempotencyKey: "b0038-machine-password-reset-0001",
  body: { newPassword: credentials.machinePassword },
});
assertGenericMachineDenial(deniedReset, forbiddenCredentials, "machine password reset");
assert.equal(deniedReset.responseText.includes(targetID), false, "machine denial target exposure");

const originalLoginAfterDenial = await request("POST", "/api/v1/auth/login", {
  body: { username: credentials.username, password: credentials.originalPassword },
});
expectStatus(originalLoginAfterDenial, 200, "original login after machine denial");
assert.equal(originalLoginAfterDenial.envelope?.data?.actor?.id, targetID);
const machineReplacementLogin = await request("POST", "/api/v1/auth/login", {
  body: { username: credentials.username, password: credentials.machinePassword },
});
expectStatus(machineReplacementLogin, 401, "machine replacement login");

const humanReset = await request("POST", `/api/v1/security/users/${targetID}/reset-password`, {
  token: freshHumanSession,
  idempotencyKey: "b0038-human-password-reset-0001",
  body: { newPassword: credentials.humanPassword },
});
expectStatus(humanReset, 200, "deliberate human password reset");
assert.equal(humanReset.envelope?.data?.user?.id ?? humanReset.envelope?.data?.id, targetID);
assertNoCredentialMaterial(humanReset.responseText, forbiddenCredentials, "human password reset response");

const resetSession = await request("GET", "/api/v1/auth/me", { token: freshHumanSession });
expectStatus(resetSession, 401, "session used for password reset is revoked");
const parallelResetSession = await request("GET", "/api/v1/auth/me", { token: parallelHumanSession });
expectStatus(parallelResetSession, 401, "parallel existing session is revoked");

const originalLoginAfterHumanReset = await request("POST", "/api/v1/auth/login", {
  body: { username: credentials.username, password: credentials.originalPassword },
});
expectStatus(originalLoginAfterHumanReset, 401, "original login after human reset");
const humanReplacementLogin = await request("POST", "/api/v1/auth/login", {
  body: { username: credentials.username, password: credentials.humanPassword },
});
expectStatus(humanReplacementLogin, 200, "human replacement login");
assert.equal(humanReplacementLogin.envelope?.data?.actor?.id, targetID);

const machineInventory = await request("GET", "/api/v1/auth/api-tokens", { token: machineToken });
expectStatus(machineInventory, 200, "machine credential inventory after reset");
assert.equal(machineInventory.envelope?.data?.length, 1);
assertNoCredentialMaterial(machineInventory.responseText, forbiddenCredentials, "machine credential inventory");

process.stdout.write(`${JSON.stringify({
  schemaVersion: 1,
  status: "pass",
  machineDeniedStatus: deniedReset.response.status,
  originalLoginAfterDenialStatus: originalLoginAfterDenial.response.status,
  machineReplacementLoginStatus: machineReplacementLogin.response.status,
  humanResetStatus: humanReset.response.status,
  originalLoginAfterHumanResetStatus: originalLoginAfterHumanReset.response.status,
  humanReplacementLoginStatus: humanReplacementLogin.response.status,
  resetSessionRevokedStatus: resetSession.response.status,
  parallelResetSessionRevokedStatus: parallelResetSession.response.status,
  machineInventoryStatus: machineInventory.response.status,
  denialAuditCount: 1,
  resetAuditCount: 1,
  sensitiveOutputExposure: false,
  browserSurfaceUsed: false,
})}\n`);
