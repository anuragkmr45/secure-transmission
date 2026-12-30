import test from "node:test";
import assert from "node:assert/strict";

import { validateApplicationInput } from "../internal/control-plane/application-registry.js";
import { requestManualApplicationDns, recordManualDnsObservation } from "../internal/control-plane/application-dns.js";
import { requestApplicationCertificate } from "../internal/control-plane/certificates.js";
import { listApplications } from "../internal/control-plane/application-registry.js";

const application = {
  id: "app-1",
  domain: "app.hexshield.test",
  current_generation: 1,
  gateway_cluster: "gateway-a",
  backend_identity: "backend.hexshield.test",
  backend_url: "https://backend.hexshield.test:9443",
};

test("public mutation validators reject undocumented fields", () => {
  const result = validateApplicationInput({
    domain: application.domain,
    environment: "dev",
    site: "lab",
    gateway_cluster: application.gateway_cluster,
    backend_identity: application.backend_identity,
    backend_url: application.backend_url,
    access_token: "must not be accepted",
  });

  assert.equal(result.ok, false);
  assert.equal(result.statusCode, 400);
  assert.equal(result.code, "unknown_request_field");
  assert.equal(result.field_count, 1);
  assert.doesNotMatch(JSON.stringify(result), /access_token|must not be accepted|Bearer|Authorization/i);
});

test("manual DNS mutations require idempotency before touching persistence", async () => {
  const pool = {
    query: async () => ({ rowCount: 0, rows: [] }),
    connect: async () => {
      throw new Error("connect must not be reached");
    },
  };

  const request = await requestManualApplicationDns(pool, application.id, {});
  const observation = await recordManualDnsObservation(pool, application.id, {}, {});

  assert.equal(request.statusCode, 400);
  assert.equal(request.body.code, "idempotency_key_required");
  assert.equal(observation.statusCode, 400);
  assert.equal(observation.body.code, "idempotency_key_required");
});

test("manual DNS mutations do not echo unknown secret-like field names", async () => {
  const result = await requestManualApplicationDns(null, application.id, {
    record_type: "A",
    target: "203.0.113.10",
    ttl: 300,
    client_secret: "must not be echoed",
  }, {
    "idempotency-key": "manual-dns-unknown-field-001",
  });

  assert.equal(result.statusCode, 400);
  assert.equal(result.body.code, "unknown_request_field");
  assert.equal(result.body.field_count, 1);
  assert.doesNotMatch(JSON.stringify(result.body), /client_secret|must not be echoed|Authorization|Bearer/i);
});

test("manual DNS mutations reject unsafe idempotency keys before touching persistence", async () => {
  const pool = {
    query: async () => ({ rowCount: 0, rows: [] }),
    connect: async () => {
      throw new Error("connect must not be reached");
    },
  };

  const request = await requestManualApplicationDns(pool, application.id, {}, {
    "idempotency-key": "Bearer-secret-manual-dns",
  });
  const observation = await recordManualDnsObservation(pool, application.id, {}, {
    "idempotency-key": "x".repeat(129),
  });

  assert.equal(request.statusCode, 400);
  assert.equal(request.body.code, "idempotency_key_sensitive");
  assert.doesNotMatch(JSON.stringify(request.body), /Bearer-secret-manual-dns|Bearer|Authorization/i);
  assert.equal(observation.statusCode, 400);
  assert.equal(observation.body.code, "idempotency_key_invalid");
  assert.doesNotMatch(JSON.stringify(observation.body), /xxxxxxxxxxxxxxxx/i);
});

test("certificate requests reject undocumented fields before database access", async () => {
  const result = await requestApplicationCertificate(null, application.id, { client_secret: true }, {
    "idempotency-key": "certificate-negative-001",
  });

  assert.equal(result.statusCode, 400);
  assert.equal(result.body.code, "unknown_request_field");
  assert.equal(result.body.field_count, 1);
  assert.doesNotMatch(JSON.stringify(result.body), /client_secret|Authorization|Bearer/i);
});

test("invalid pagination is a client error with a stable code", async () => {
  await assert.rejects(
    () => listApplications(null, { limit: 0 }),
    (error) => error.statusCode === 400 && error.code === "pagination_limit_invalid",
  );
  await assert.rejects(
    () => listApplications(null, { limit: 10, cursor: "not-a-cursor" }),
    (error) => error.statusCode === 400 && error.code === "pagination_cursor_invalid",
  );
});
