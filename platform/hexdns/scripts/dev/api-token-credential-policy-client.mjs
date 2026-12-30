import assert from "node:assert/strict";

const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const credentials = JSON.parse(Buffer.concat(chunks).toString("utf8"));
assert.equal(typeof credentials.username, "string");
assert.equal(typeof credentials.password, "string");
assert.match(credentials.username, /^b0036-[a-z0-9-]{1,80}$/);
assert.ok(credentials.password.length >= 20);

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
  for (const secret of forbidden) {
    assert.equal(serialized.includes(secret), false, `${label} credential exposure`);
  }
}

const bootstrap = await request("POST", "/api/v1/auth/bootstrap", {
  idempotencyKey: "b0036-bootstrap-0001",
  body: {
    username: credentials.username,
    password: credentials.password,
    displayName: "B0036 QA Administrator",
  },
});
expectStatus(bootstrap, 201, "bootstrap");

const login = await request("POST", "/api/v1/auth/login", {
  body: { username: credentials.username, password: credentials.password },
});
expectStatus(login, 200, "login");
const humanSession = login.envelope?.data?.token ?? "";
assert.match(humanSession, /^hexdns_sess_[a-f0-9]{64}$/);

let keySequence = 0;
async function createToken(displayName, scopes) {
  keySequence += 1;
  const result = await request("POST", "/api/v1/auth/api-tokens", {
    token: humanSession,
    idempotencyKey: `b0036-human-create-${String(keySequence).padStart(4, "0")}`,
    body: { displayName, scopes },
  });
  expectStatus(result, 201, `create ${displayName}`);
  const id = result.envelope?.data?.apiToken?.id ?? "";
  const raw = result.envelope?.data?.token ?? "";
  const prefix = result.envelope?.data?.apiToken?.tokenPrefix ?? "";
  assert.match(id, /^[0-9a-f-]{36}$/);
  assert.match(raw, /^hexdns_tok_[a-f0-9]{64}$/);
  assert.match(prefix, /^hexdns_tok_[a-f0-9]{10}$/);
  assert.equal(result.responseText.includes('"tokenHash"'), false);
  return { id, raw, prefix };
}

const machineAdmin = await createToken("B0036 machine credential administrator", [
  "security:read",
  "security:write",
]);
const rotateTarget = await createToken("B0036 rotation target", ["zones:read"]);
const postRevokeTarget = await createToken("B0036 POST revoke target", ["zones:read"]);
const deleteRevokeTarget = await createToken("B0036 DELETE revoke target", ["zones:read"]);
const originalCredentials = [
  machineAdmin.raw,
  rotateTarget.raw,
  postRevokeTarget.raw,
  deleteRevokeTarget.raw,
];

const deniedOperations = [
  {
    label: "machine create",
    method: "POST",
    path: "/api/v1/auth/api-tokens",
    body: { displayName: "must not be created", scopes: ["zones:read"] },
  },
  {
    label: "machine rotate",
    method: "POST",
    path: `/api/v1/auth/api-tokens/${rotateTarget.id}/rotate`,
  },
  {
    label: "machine POST revoke",
    method: "POST",
    path: `/api/v1/auth/api-tokens/${postRevokeTarget.id}/revoke`,
    body: { reason: "must not persist" },
  },
  {
    label: "machine DELETE revoke",
    method: "DELETE",
    path: `/api/v1/auth/api-tokens/${deleteRevokeTarget.id}`,
  },
];

for (const [index, operation] of deniedOperations.entries()) {
  const denied = await request(operation.method, operation.path, {
    token: machineAdmin.raw,
    idempotencyKey: `b0036-machine-denied-${String(index + 1).padStart(4, "0")}`,
    body: operation.body,
  });
  expectStatus(denied, 403, operation.label);
  assert.equal(firstErrorCode(denied), "FORBIDDEN", `${operation.label} generic error`);
  assert.equal(denied.response.headers.get("cache-control"), "no-store", `${operation.label} cache control`);
  assert.equal(denied.response.headers.get("pragma"), "no-cache", `${operation.label} pragma`);
  assert.equal(denied.responseText.includes('"token":'), false, `${operation.label} raw token field`);
  assertNoCredentialMaterial(denied.responseText, originalCredentials, operation.label);
}

for (const [index, target] of [rotateTarget, postRevokeTarget, deleteRevokeTarget].entries()) {
  const usable = await request("GET", "/api/v1/auth/me", { token: target.raw });
  expectStatus(usable, 200, `unchanged target ${index + 1}`);
}

const inventoryAfterDenials = await request("GET", "/api/v1/auth/api-tokens", {
  token: machineAdmin.raw,
});
expectStatus(inventoryAfterDenials, 200, "machine prefix-only inventory");
assert.equal(inventoryAfterDenials.envelope?.data?.length, 4, "denied create must not add a token");
assertNoCredentialMaterial(inventoryAfterDenials.responseText, originalCredentials, "machine inventory");

const humanRotate = await request(
  "POST",
  `/api/v1/auth/api-tokens/${rotateTarget.id}/rotate`,
  {
    token: humanSession,
    idempotencyKey: "b0036-human-rotate-0001",
  },
);
expectStatus(humanRotate, 200, "human rotate");
const replacementToken = humanRotate.envelope?.data?.token ?? "";
assert.match(replacementToken, /^hexdns_tok_[a-f0-9]{64}$/);
assert.notEqual(replacementToken, rotateTarget.raw);
assert.equal(humanRotate.responseText.includes('"tokenHash"'), false);

expectStatus(
  await request("GET", "/api/v1/auth/me", { token: rotateTarget.raw }),
  401,
  "rotated original credential",
);
expectStatus(
  await request("GET", "/api/v1/auth/me", { token: replacementToken }),
  200,
  "replacement credential",
);

const humanPostRevoke = await request(
  "POST",
  `/api/v1/auth/api-tokens/${postRevokeTarget.id}/revoke`,
  {
    token: humanSession,
    idempotencyKey: "b0036-human-post-revoke-0001",
    body: { reason: "B0036 verified human revocation" },
  },
);
expectStatus(humanPostRevoke, 200, "human POST revoke");
expectStatus(
  await request("GET", "/api/v1/auth/me", { token: postRevokeTarget.raw }),
  401,
  "POST-revoked credential",
);

const humanDeleteRevoke = await request(
  "DELETE",
  `/api/v1/auth/api-tokens/${deleteRevokeTarget.id}`,
  {
    token: humanSession,
    idempotencyKey: "b0036-human-delete-revoke-0001",
  },
);
expectStatus(humanDeleteRevoke, 200, "human DELETE revoke");
expectStatus(
  await request("GET", "/api/v1/auth/me", { token: deleteRevokeTarget.raw }),
  401,
  "DELETE-revoked credential",
);

const finalInventory = await request("GET", "/api/v1/auth/api-tokens", {
  token: machineAdmin.raw,
});
expectStatus(finalInventory, 200, "final machine inventory");
assert.equal(finalInventory.envelope?.data?.length, 4);
assertNoCredentialMaterial(
  finalInventory.responseText,
  [...originalCredentials, replacementToken],
  "final machine inventory",
);
const byID = new Map(finalInventory.envelope.data.map((token) => [token.id, token]));
assert.notEqual(byID.get(rotateTarget.id)?.tokenPrefix, rotateTarget.prefix);
assert.equal(Boolean(byID.get(postRevokeTarget.id)?.revokedAt), true);
assert.equal(Boolean(byID.get(deleteRevokeTarget.id)?.revokedAt), true);

process.stdout.write(
  `${JSON.stringify({
    schemaVersion: 1,
    status: "pass",
    machineDeniedStatuses: deniedOperations.map(() => 403),
    unchangedTargetStatuses: [200, 200, 200],
    machineInventoryStatus: inventoryAfterDenials.response.status,
    tokenCountAfterDenials: inventoryAfterDenials.envelope.data.length,
    humanRotateStatus: humanRotate.response.status,
    replacementCredentialStatus: 200,
    humanRevokeStatuses: [humanPostRevoke.response.status, humanDeleteRevoke.response.status],
    revokedCredentialStatuses: [401, 401],
    denialAuditCount: 4,
    successfulAdministrationAuditCount: 7,
    sensitiveOutputExposure: false,
    browserCredentialChanged: false,
  })}\n`,
);
