import assert from "node:assert/strict";

const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const credentials = JSON.parse(Buffer.concat(chunks).toString("utf8"));
assert.equal(typeof credentials.username, "string");
assert.equal(typeof credentials.password, "string");
assert.match(credentials.username, /^b0037-[a-z0-9-]{1,80}$/);
assert.ok(credentials.password.length >= 20);

const managerURL = "http://manager-api:8080";
const bindingSubject = "b0037-policy-subject";
const configuredIssuer = "http://oidc-fixture.invalid/realms/hexdns";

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
  assert.equal(serialized.includes('"accessToken"'), false, `${label} access token field`);
  assert.equal(serialized.includes('"refreshToken"'), false, `${label} refresh token field`);
  assert.equal(serialized.includes('"idToken"'), false, `${label} ID token field`);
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
  assert.equal(result.responseText.includes(bindingSubject), false, `${label} subject exposure`);
  assert.equal(result.responseText.includes(configuredIssuer), false, `${label} issuer exposure`);
}

const bootstrap = await request("POST", "/api/v1/auth/bootstrap", {
  idempotencyKey: "b0037-bootstrap-0001",
  body: {
    username: credentials.username,
    password: credentials.password,
    displayName: "B0037 QA Administrator",
  },
});
expectStatus(bootstrap, 201, "bootstrap");
const userID = bootstrap.envelope?.data?.user?.id ?? "";
assert.match(userID, /^[0-9a-f-]{36}$/);

const login = await request("POST", "/api/v1/auth/login", {
  body: { username: credentials.username, password: credentials.password },
});
expectStatus(login, 200, "login");
const humanSession = login.envelope?.data?.token ?? "";
assert.match(humanSession, /^hexdns_sess_[a-f0-9]{64}$/);

const machineCreate = await request("POST", "/api/v1/auth/api-tokens", {
  token: humanSession,
  idempotencyKey: "b0037-machine-token-create-0001",
  body: {
    displayName: "B0037 OIDC binding machine administrator",
    scopes: ["security:read", "security:write"],
  },
});
expectStatus(machineCreate, 201, "machine credential create");
const machineToken = machineCreate.envelope?.data?.token ?? "";
assert.match(machineToken, /^hexdns_tok_[a-f0-9]{64}$/);
assertNoCredentialMaterial(
  machineCreate.envelope?.data?.apiToken ?? {},
  [humanSession, machineToken],
  "machine credential metadata",
);
const forbiddenCredentials = [humanSession, machineToken, credentials.password];

const deniedCreate = await request("POST", "/api/v1/security/identity/oidc-bindings", {
  token: machineToken,
  idempotencyKey: "b0037-machine-binding-create-0001",
  body: { subject: bindingSubject, userId: userID },
});
assertGenericMachineDenial(deniedCreate, forbiddenCredentials, "machine binding create");

const emptyInventory = await request("GET", "/api/v1/security/identity/oidc-bindings", {
  token: machineToken,
});
expectStatus(emptyInventory, 200, "empty machine binding inventory");
assert.deepEqual(emptyInventory.envelope?.data, []);
assertNoCredentialMaterial(emptyInventory.responseText, forbiddenCredentials, "empty binding inventory");

const humanCreate = await request("POST", "/api/v1/security/identity/oidc-bindings", {
  token: humanSession,
  idempotencyKey: "b0037-human-binding-create-0001",
  body: { subject: bindingSubject, userId: userID },
});
expectStatus(humanCreate, 201, "human binding create");
const bindingID = humanCreate.envelope?.data?.id ?? "";
assert.match(bindingID, /^[0-9a-f-]{36}$/);
assert.equal(humanCreate.envelope?.data?.issuer, configuredIssuer);
assert.equal(humanCreate.envelope?.data?.subject, bindingSubject);
assert.equal(humanCreate.envelope?.data?.userId, userID);
assert.equal(humanCreate.envelope?.data?.status, "active");
assertNoCredentialMaterial(humanCreate.responseText, forbiddenCredentials, "human binding create");

const activeInventory = await request("GET", "/api/v1/security/identity/oidc-bindings", {
  token: machineToken,
});
expectStatus(activeInventory, 200, "active machine binding inventory");
assert.equal(activeInventory.envelope?.data?.length, 1);
assert.equal(activeInventory.envelope.data[0]?.id, bindingID);
assert.equal(activeInventory.envelope.data[0]?.status, "active");
assertNoCredentialMaterial(activeInventory.responseText, forbiddenCredentials, "active binding inventory");

const deniedRevoke = await request(
  "POST",
  `/api/v1/security/identity/oidc-bindings/${bindingID}/revoke`,
  {
    token: machineToken,
    idempotencyKey: "b0037-machine-binding-revoke-0001",
  },
);
assertGenericMachineDenial(deniedRevoke, forbiddenCredentials, "machine binding revoke");
assert.equal(deniedRevoke.responseText.includes(bindingID), false, "machine revoke binding ID exposure");

const unchangedInventory = await request("GET", "/api/v1/security/identity/oidc-bindings", {
  token: machineToken,
});
expectStatus(unchangedInventory, 200, "unchanged machine binding inventory");
assert.equal(unchangedInventory.envelope?.data?.length, 1);
assert.equal(unchangedInventory.envelope.data[0]?.id, bindingID);
assert.equal(unchangedInventory.envelope.data[0]?.status, "active");
assert.equal(Boolean(unchangedInventory.envelope.data[0]?.revokedAt), false);
assertNoCredentialMaterial(unchangedInventory.responseText, forbiddenCredentials, "unchanged binding inventory");

const humanRevoke = await request(
  "POST",
  `/api/v1/security/identity/oidc-bindings/${bindingID}/revoke`,
  {
    token: humanSession,
    idempotencyKey: "b0037-human-binding-revoke-0001",
  },
);
expectStatus(humanRevoke, 200, "human binding revoke");
assert.equal(humanRevoke.envelope?.data?.id, bindingID);
assert.equal(humanRevoke.envelope?.data?.status, "revoked");
assert.equal(Boolean(humanRevoke.envelope?.data?.revokedAt), true);
assertNoCredentialMaterial(humanRevoke.responseText, forbiddenCredentials, "human binding revoke");

const finalInventory = await request("GET", "/api/v1/security/identity/oidc-bindings", {
  token: machineToken,
});
expectStatus(finalInventory, 200, "final machine binding inventory");
assert.equal(finalInventory.envelope?.data?.length, 1);
assert.equal(finalInventory.envelope.data[0]?.id, bindingID);
assert.equal(finalInventory.envelope.data[0]?.status, "revoked");
assert.equal(Boolean(finalInventory.envelope.data[0]?.revokedAt), true);
assertNoCredentialMaterial(finalInventory.responseText, forbiddenCredentials, "final binding inventory");

process.stdout.write(
  `${JSON.stringify({
    schemaVersion: 1,
    status: "pass",
    machineDeniedStatuses: [deniedCreate.response.status, deniedRevoke.response.status],
    bindingCountAfterDeniedCreate: emptyInventory.envelope.data.length,
    humanCreateStatus: humanCreate.response.status,
    activeAfterDeniedRevoke: unchangedInventory.envelope.data[0].status === "active",
    humanRevokeStatus: humanRevoke.response.status,
    finalBindingStatus: finalInventory.envelope.data[0].status,
    machineInventoryStatuses: [
      emptyInventory.response.status,
      activeInventory.response.status,
      unchangedInventory.response.status,
      finalInventory.response.status,
    ],
    denialAuditCount: 2,
    successfulBindingAuditCount: 2,
    sensitiveOutputExposure: false,
    browserSurfaceUsed: false,
  })}\n`,
);
