import assert from "node:assert/strict";
import { createHash, webcrypto } from "node:crypto";
import test from "node:test";

import {
  ApiClient,
  ApiError,
  applicationArtifactsPath,
  auditExportPath,
  auditVerificationPath,
  buildQuery,
  devicePostureFindingAcknowledgementPath,
  devicePostureFindingsPath,
  devicePostureReportsPath,
  endpointFor,
  itemPath,
  localAuditExportFilename,
  normalizeCollection,
  userFacingApiError,
} from "../js/api.js";

function jsonResponse(payload, options = {}) {
  const headers = new Headers({ "content-type": "application/json", ...(options.headers ?? {}) });
  return new Response(payload === null ? null : JSON.stringify(payload), {
    status: options.status ?? 200,
    headers,
  });
}

test("login uses the versioned same-origin API, cookies, and optional MFA without CSRF", async () => {
  let captured;
  const client = new ApiClient({
    fetchImpl: async (url, options) => {
      captured = { url, options };
      return jsonResponse({ user: { username: "security.admin" } }, {
        headers: { "x-csrf-token": "csrf-after-login" },
      });
    },
  });

  await client.login("security.admin", "correct horse", "123456");

  assert.equal(captured.url, "/api/v1/auth/login");
  assert.equal(captured.options.method, "POST");
  assert.equal(captured.options.credentials, "same-origin");
  assert.equal(captured.options.cache, "no-store");
  assert.deepEqual(JSON.parse(captured.options.body), {
    username: "security.admin",
    password: "correct horse",
    mfa_code: "123456",
  });
  assert.equal(captured.options.headers.has("X-CSRF-Token"), false);
  assert.equal(client.getCsrfToken(), "csrf-after-login");
});

test("mutations send CSRF captured from a session response", async () => {
  const calls = [];
  const client = new ApiClient({
    fetchImpl: async (url, options) => {
      calls.push({ url, options });
      if (url.endsWith("/auth/me")) return jsonResponse({ user: { username: "admin" }, csrf_token: "bound-token" });
      return jsonResponse({ id: "app-1" }, { status: 201 });
    },
  });

  await client.me();
  await client.create("/applications", { name: "ERP" });

  assert.equal(calls[1].options.headers.get("X-CSRF-Token"), "bound-token");
  assert.equal(calls[1].options.headers.get("Content-Type"), "application/json");
});

test("unsafe requests fail closed when the session has no CSRF token", async () => {
  let called = false;
  const client = new ApiClient({
    fetchImpl: async () => {
      called = true;
      return jsonResponse({});
    },
  });
  await assert.rejects(
    client.create("/applications", { name: "ERP" }),
    (error) => error instanceof ApiError && error.code === "csrf_token_missing",
  );
  assert.equal(called, false);
});

test("collection responses tolerate arrays and the preferred page envelope", () => {
  assert.deepEqual(normalizeCollection([{ id: 1 }, { id: 2 }]), {
    items: [{ id: 1 }, { id: 2 }],
    total: 2,
    page: 1,
    page_size: 2,
  });
  assert.deepEqual(
    normalizeCollection({ items: [{ id: 3 }], total: 41, page: 3, page_size: 20 }),
    { items: [{ id: 3 }], total: 41, page: 3, page_size: 20 },
  );
});

test("Activity history consumes the runtime page shape with pagination and shows a support request ID on errors", async () => {
  const calls = [];
  const event = {
    sequence: 42,
    id: "11111111-1111-4111-8111-111111111111",
    occurred_at: "2026-08-08T12:00:00.000Z",
    request_id: "request-from-event",
    actor_type: "identity",
    actor_id: "admin-1",
    action: "device.security_revoke",
    resource_type: "device",
    resource_id: "33333333-3333-4333-8333-333333333333",
    result: "success",
    source_ip: "10.0.0.10",
    details: { reason: "administrator_requested" },
    previous_hash: "0".repeat(64),
    event_hash: "a".repeat(64),
  };
  const client = new ApiClient({
    fetchImpl: async (url, options) => {
      calls.push({ url, options });
      return jsonResponse({ items: [event], total: 51, page: 2, page_size: 25 });
    },
  });
  const page = await client.collection(endpointFor("audit"), { page: 2, page_size: 25, search: "device revoke" });
  assert.deepEqual(page, { items: [event], total: 51, page: 2, page_size: 25 });
  assert.equal(calls[0].url, "/api/v1/audit-events?page=2&page_size=25&search=device+revoke");

  const failingClient = new ApiClient({
    fetchImpl: async () => jsonResponse(
      { error: { code: "AUDIT_READ_FAILED", message: "Activity history could not be loaded" } },
      { status: 503, headers: { "x-request-id": "audit-request-42" } },
    ),
  });
  await assert.rejects(failingClient.collection(endpointFor("audit")), (error) => {
    assert.equal(
      userFacingApiError(error),
      "Activity history could not be loaded Support reference: audit-request-42.",
    );
    return true;
  });
});

test("query construction omits empty values and safely encodes local search input", () => {
  assert.equal(
    buildQuery({ page: 2, page_size: 25, search: "ERP & finance", status: "" }),
    "?page=2&page_size=25&search=ERP+%26+finance",
  );
});

test("API failures expose bounded safe details and trigger unauthorized callback", async () => {
  let unauthorized = 0;
  const client = new ApiClient({
    fetchImpl: async () => jsonResponse(
      { code: "SESSION_EXPIRED", message: "Session expired" },
      { status: 401, headers: { "x-request-id": "req-123" } },
    ),
    onUnauthorized: () => { unauthorized += 1; },
  });

  await assert.rejects(
    client.me(),
    (error) => error instanceof ApiError
      && error.status === 401
      && error.code === "SESSION_EXPIRED"
      && error.requestId === "req-123",
  );
  assert.equal(unauthorized, 1);
});

test("nested problem responses normalize canonical code, message, and details", async () => {
  const client = new ApiClient({
    fetchImpl: async () => jsonResponse(
      {
        error: {
          code: "MFA_REQUIRED",
          message: "Additional verification required",
          details: { factor: "totp", attempts_remaining: 2 },
        },
      },
      { status: 401 },
    ),
  });
  await assert.rejects(
    client.login("admin", "a sufficiently long password"),
    (error) => error.code === "MFA_REQUIRED"
      && error.message === "Additional verification required"
      && error.details.factor === "totp"
      && error.details.attempts_remaining === 2,
  );
});

test("untrusted API diagnostics are bounded before ApiError retains them", async () => {
  const client = new ApiClient({
    fetchImpl: async () => jsonResponse({
      error: {
        code: `CODE_${"X".repeat(200)}`,
        message: `Failure ${"x".repeat(700)}`,
        details: {
          note: "n".repeat(2_000),
          entries: Array.from({ length: 100 }, (_, index) => index),
          nested: { one: { two: { three: { four: "not retained" } } } },
        },
      },
    }, { status: 400, headers: { "x-request-id": "r".repeat(400) } }),
  });

  await assert.rejects(client.request("/applications"), (error) => {
    assert.ok(error instanceof ApiError);
    assert.equal(error.code.length, 100);
    assert.equal(error.message.length, 500);
    assert.equal(error.requestId.length, 200);
    assert.equal(error.details.note.length, 1_000);
    assert.equal(error.details.entries.length, 50);
    assert.equal(error.details.nested.one.two.three, "[truncated]");
    return true;
  });
});

test("resource endpoints and record paths remain centralized and encoded", () => {
  assert.equal(endpointFor("change-requests"), "/change-requests");
  assert.equal(endpointFor("audit"), "/audit-events");
  assert.equal(endpointFor("gateways"), "/tunnel/gateways");
  assert.equal(
    applicationArtifactsPath("123e4567-e89b-42d3-a456-426614174000"),
    "/applications/123e4567-e89b-42d3-a456-426614174000/artifacts",
  );
  assert.equal(auditVerificationPath(), "/audit-events/verify");
  assert.equal(devicePostureReportsPath("device/one"), "/devices/device%2Fone/posture/reports");
  assert.equal(devicePostureFindingsPath("device/one"), "/devices/device%2Fone/posture/findings");
  assert.equal(
    devicePostureFindingAcknowledgementPath("device/one", "finding/two"),
    "/devices/device%2Fone/posture/findings/finding%2Ftwo/acknowledge",
  );
  assert.equal(itemPath("change-requests", "change/one", "transition"), "/change-requests/change%2Fone/transition");
  assert.throws(() => endpointFor("unknown"), /Unknown API resource/);
});

test("absolute or protocol-relative API paths are rejected", async () => {
  const client = new ApiClient({ fetchImpl: async () => jsonResponse({}) });
  await assert.rejects(client.request("https://outside.invalid/data"), TypeError);
  await assert.rejects(client.request("//outside.invalid/data"), TypeError);
});

test("downloads use a dedicated five-minute budget and return bounded integrity metadata", async () => {
  const bytes = Buffer.from("verified personalized package");
  let captured;
  const client = new ApiClient({
    timeoutMs: 1,
    fetchImpl: async (url, options) => {
      captured = { url, options };
      return new Response(bytes, {
        status: 200,
        headers: {
          "content-type": "application/zip",
          "content-disposition": "attachment; filename=secure-transmission-device.zip",
          "content-length": String(bytes.length),
          "x-content-sha256": "AB".repeat(32),
          "x-client-package-scope": "device",
        },
      });
    },
  });

  assert.equal(client.downloadTimeoutMs, 300_000);
  const result = await client.download("/access/download");
  assert.equal(captured.url, "/api/v1/access/download");
  assert.equal(captured.options.credentials, "same-origin");
  assert.equal(captured.options.cache, "no-store");
  assert.equal(result.fileName, "secure-transmission-device.zip");
  assert.equal(result.sha256, "ab".repeat(32));
  assert.equal(result.sizeBytes, bytes.length);
  assert.equal(result.scope, "device");
  assert.equal(result.blob.size, bytes.length);
});

test("downloads fail closed on missing metadata, byte-count mismatch, and their dedicated timeout", async () => {
  const missingMetadata = new ApiClient({
    fetchImpl: async () => new Response("package", { status: 200 }),
  });
  await assert.rejects(
    missingMetadata.download("/access/download"),
    (error) => error instanceof ApiError && error.code === "download_metadata_invalid",
  );

  const wrongLength = new ApiClient({
    fetchImpl: async () => new Response("package", {
      status: 200,
      headers: {
        "content-length": "8",
        "x-content-sha256": "ab".repeat(32),
        "x-client-package-scope": "device",
      },
    }),
  });
  await assert.rejects(
    wrongLength.download("/access/download"),
    (error) => error instanceof ApiError && error.code === "download_size_mismatch",
  );

  const timeout = new ApiClient({
    timeoutMs: 60_000,
    downloadTimeoutMs: 5,
    fetchImpl: async (_url, options) => new Promise((_resolve, reject) => {
      options.signal.addEventListener("abort", () => {
        const error = new Error("aborted");
        error.name = "AbortError";
        reject(error);
      }, { once: true });
    }),
  });
  await assert.rejects(
    timeout.download("/access/download"),
    (error) => error instanceof ApiError && error.code === "timeout",
  );
});

test("activity export carries only supported current filters and uses a local safe filename", () => {
  assert.equal(
    auditExportPath({
      page: 7,
      page_size: 25,
      status: "",
      search: "device revoke",
      actor_id: "admin/one",
      action: "device.security_revoke",
      resource_type: "device",
    }),
    "/audit-events/export?actor_id=admin%2Fone&action=device.security_revoke&resource_type=device&search=device+revoke",
  );
  assert.equal(
    localAuditExportFilename("2026-08-09T12:34:56.789Z"),
    "secure-transmission-activity-20260809T123456Z.jsonl",
  );
  assert.throws(() => auditExportPath({ search: "x".repeat(101) }), /not safe/u);
  assert.throws(() => auditExportPath({ status: "failure" }), /cannot be represented/u);
  assert.throws(() => localAuditExportFilename("not-a-date"), /valid export time/u);
});

test("activity export hashes the exact NDJSON bytes before returning a downloadable blob", async () => {
  const body = Buffer.from('{"kind":"secure-transmission.audit-export.v1","event_count":1}\n{"sequence":1}\n', "utf8");
  const sha256 = createHash("sha256").update(body).digest("hex");
  let captured;
  const client = new ApiClient({
    cryptoImpl: webcrypto,
    fetchImpl: async (url, options) => {
      captured = { url, options };
      return new Response(body, {
        status: 200,
        headers: {
          "content-type": "application/x-ndjson; charset=utf-8",
          "content-length": String(body.byteLength),
          "x-content-sha256": sha256.toUpperCase(),
        },
      });
    },
  });

  const result = await client.downloadAuditExport(auditExportPath({ search: "device" }));
  assert.equal(captured.url, "/api/v1/audit-events/export?search=device");
  assert.equal(captured.options.method, "GET");
  assert.equal(captured.options.credentials, "same-origin");
  assert.equal(captured.options.cache, "no-store");
  assert.equal(captured.options.headers.get("Accept"), "application/x-ndjson");
  assert.equal(result.sha256, sha256);
  assert.equal(result.sizeBytes, body.length);
  assert.equal(result.blob.type, "application/x-ndjson");
  assert.equal(await result.blob.text(), body.toString("utf8"));
});

test("activity export rejects an oversized Content-Length before reading response bytes", async () => {
  let bodyRead = false;
  const client = new ApiClient({
    cryptoImpl: webcrypto,
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      headers: new Headers({
        "content-type": "application/x-ndjson; charset=utf-8",
        "content-length": String(64 * 1024 * 1024 + 1),
        "x-content-sha256": "00".repeat(32),
      }),
      body: null,
      arrayBuffer: async () => {
        bodyRead = true;
        return new ArrayBuffer(1);
      },
    }),
  });

  await assert.rejects(
    client.downloadAuditExport("/audit-events/export"),
    (error) => error instanceof ApiError
      && error.code === "audit_export_size_invalid"
      && /No file was downloaded/u.test(error.message),
  );
  assert.equal(bodyRead, false);
});

test("activity export returns no blob when the digest is missing, mismatched, or unverifiable", async () => {
  const body = Buffer.from('{"kind":"secure-transmission.audit-export.v1"}\n', "utf8");
  const missing = new ApiClient({
    cryptoImpl: webcrypto,
    fetchImpl: async () => new Response(body, { headers: { "content-type": "application/x-ndjson" } }),
  });
  await assert.rejects(
    missing.downloadAuditExport("/audit-events/export"),
    (error) => error instanceof ApiError && error.code === "audit_export_metadata_invalid",
  );

  const mismatched = new ApiClient({
    cryptoImpl: webcrypto,
    fetchImpl: async () => new Response(body, {
      headers: {
        "content-type": "application/x-ndjson",
        "x-content-sha256": "00".repeat(32),
      },
    }),
  });
  await assert.rejects(
    mismatched.downloadAuditExport("/audit-events/export"),
    (error) => error instanceof ApiError
      && error.code === "audit_export_digest_mismatch"
      && /No file was downloaded/u.test(error.message),
  );

  let fetched = false;
  const unavailable = new ApiClient({
    cryptoImpl: null,
    fetchImpl: async () => {
      fetched = true;
      return new Response(body);
    },
  });
  await assert.rejects(
    unavailable.downloadAuditExport("/audit-events/export"),
    (error) => error instanceof ApiError && error.code === "audit_export_verification_unavailable",
  );
  assert.equal(fetched, false);
  await assert.rejects(() => mismatched.downloadAuditExport("/applications"), /dedicated export endpoint/u);
});
