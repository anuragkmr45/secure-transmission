import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import { createServer as createApiServer } from "../services/api/server.js";
import { createProbeAuthHeaders, loadProbeAuthConfig } from "../services/probe/auth.js";
import { createServer as createProbeServer, runProbe } from "../services/probe/server.js";

const SECRET_VALUE = "local-probe-fixture-material-with-at-least-32-bytes";
const PROBE_ENV = Object.freeze({
  HEXSHIELD_PROBE_AUTH_SECRET_REF: "env:HEXSHIELD_TEST_PROBE_SECRET",
  HEXSHIELD_TEST_PROBE_SECRET: SECRET_VALUE,
  HEXSHIELD_PROBE_ID: "probe-fixture",
});
const APP_ONE = Object.freeze({
  id: "11111111-1111-4111-8111-111111111111",
  domain: "app.hexshield.test",
  current_generation: 1,
  gateway_cluster: "gateway-a",
  backend_transport_mode: "MTLS",
  status: "DNS_OBSERVED",
});
const APP_TWO = Object.freeze({
  id: "22222222-2222-4222-8222-222222222222",
  domain: "other.hexshield.test",
  current_generation: 1,
  gateway_cluster: "gateway-a",
  backend_transport_mode: "MTLS",
  status: "DNS_OBSERVED",
});
const APP_HTTP = Object.freeze({
  id: "33333333-3333-4333-8333-333333333333",
  domain: "dns.hexmon.internal",
  current_generation: 1,
  gateway_cluster: "gateway-a",
  backend_transport_mode: "HTTP_LEGACY",
  health_check_path: "/",
  status: "DNS_OBSERVED",
});

test("probe ingestion requires a fresh signed request and rejects replay cross-application and stale evidence", async () => {
  const pool = createProbeFakePool();
  const authConfig = await loadProbeAuthConfig(PROBE_ENV);
  const server = await createApiServer({ pool, migrate: false, env: PROBE_ENV });
  await listen(server);
  const port = server.address().port;

  try {
    const targetPath = `/api/v1/probe-target?domain=${APP_ONE.domain}`;
    const target = await signedJson(port, "GET", targetPath, undefined, authConfig, "probe-target-correlation-0001");
    assert.equal(target.statusCode, 200);
    assert.deepEqual(target.body.probe_target, {
      id: APP_ONE.id,
      domain: APP_ONE.domain,
      current_generation: 1,
      gateway_cluster: "gateway-a",
      backend_transport_mode: "MTLS",
      health_check_path: "/",
      expected_xds_snapshot_version: "gateway-a-v1",
      expected_sds_gateway_secret_version: "gateway-a-sds-v1",
    });

    const unsigned = await requestJson(port, "POST", `/api/v1/applications/${APP_ONE.id}/probe-results`, passingProbe({
      app: APP_ONE,
      correlationId: "probe-correlation-unsigned-0001",
      serial: "01",
    }));
    assert.equal(unsigned.statusCode, 401);

    const correlationId = "probe-correlation-valid-0001";
    const path = `/api/v1/applications/${APP_ONE.id}/probe-results`;
    const payload = passingProbe({ app: APP_ONE, correlationId, serial: "01" });
    const signed = await signedRequest(port, "POST", path, payload, authConfig, correlationId);
    const accepted = await sendPreparedRequest(port, signed);
    const replayed = await sendPreparedRequest(port, signed);

    assert.equal(accepted.statusCode, 202);
    assert.equal(accepted.body.activation.status, "ACTIVE");
    assert.equal(replayed.statusCode, 409);
    assert.equal(replayed.body.error, "probe evidence was already recorded");
    assert.equal(pool.evidence.length, 1);
    assert.equal(pool.apps.get(APP_ONE.id).status, "ACTIVE");

    const crossCorrelation = "probe-correlation-cross-app-0001";
    const crossPath = `/api/v1/applications/${APP_TWO.id}/probe-results`;
    const cross = await signedJson(
      port,
      "POST",
      crossPath,
      passingProbe({ app: APP_ONE, correlationId: crossCorrelation, serial: "02" }),
      authConfig,
      crossCorrelation,
    );
    assert.equal(cross.statusCode, 409);
    assert.match(cross.body.activation.failures.join(","), /application_domain_mismatch/);

    const staleCorrelation = "probe-correlation-stale-gen-0001";
    const stale = await signedJson(
      port,
      "POST",
      path,
      passingProbe({ app: { ...APP_ONE, current_generation: 2 }, correlationId: staleCorrelation, serial: "01" }),
      authConfig,
      staleCorrelation,
    );
    assert.equal(stale.statusCode, 409);
    assert.match(stale.body.activation.failures.join(","), /application_generation_mismatch/);
    assert.doesNotMatch(JSON.stringify([...pool.evidence, ...pool.audits]), new RegExp(SECRET_VALUE));
  } finally {
    await close(server);
  }
});

test("HTTP legacy application activation accepts generic backend evidence through the gateway", async () => {
  const pool = createProbeFakePool({
    apps: [APP_HTTP],
    generationDesiredState: acknowledgedGatewayRuntimeState(APP_HTTP),
    policyBundle: null,
    certificates: [{ application_id: APP_HTTP.id, generation: 1, serial_number: "33" }],
  });
  const authConfig = await loadProbeAuthConfig(PROBE_ENV);
  const server = await createApiServer({ pool, migrate: false, env: PROBE_ENV });
  await listen(server);

  try {
    const correlationId = "probe-correlation-http-legacy-0001";
    const payload = {
      ...passingProbe({ app: APP_HTTP, correlationId, serial: "33" }),
      backend_service: null,
      backend_client_subject: null,
      checks: {
        ...passingProbe({ app: APP_HTTP, correlationId, serial: "33" }).checks,
        backend_mtls_authorized: false,
        identity_headers_sanitized: false,
        access_policy_authorized: false,
      },
    };
    const response = await signedJson(
      server.address().port,
      "POST",
      `/api/v1/applications/${APP_HTTP.id}/probe-results`,
      payload,
      authConfig,
      correlationId,
    );

    assert.equal(response.statusCode, 202);
    assert.equal(response.body.activation.status, "ACTIVE");
    assert.equal(pool.apps.get(APP_HTTP.id).status, "ACTIVE");
  } finally {
    await close(server);
  }
});

test("activation rejects signed evidence until persisted DNS generation and certificate prerequisites pass", async () => {
  const pool = createProbeFakePool({
    apps: [{ ...APP_ONE, status: "VALIDATED" }],
    generationStatus: "VALIDATED",
    certificates: [],
  });
  const authConfig = await loadProbeAuthConfig(PROBE_ENV);
  const server = await createApiServer({ pool, migrate: false, env: PROBE_ENV });
  await listen(server);

  try {
    const correlationId = "probe-correlation-prereq-0001";
    const response = await signedJson(
      server.address().port,
      "POST",
      `/api/v1/applications/${APP_ONE.id}/probe-results`,
      passingProbe({ app: APP_ONE, correlationId, serial: "01" }),
      authConfig,
      correlationId,
    );

    assert.equal(response.statusCode, 409);
    assert.deepEqual(response.body.activation.failures.filter((failure) => failure.endsWith("_ready") || failure.endsWith("_missing")), [
      "application_lifecycle_not_ready",
      "application_generation_not_ready",
      "issued_certificate_missing",
    ]);
    assert.equal(pool.apps.get(APP_ONE.id).status, "VALIDATED");
  } finally {
    await close(server);
  }
});

test("activation rejects signed evidence until gateway runtime ACK is reconciled", async () => {
  const pool = createProbeFakePool({
    generationDesiredState: {},
  });
  const authConfig = await loadProbeAuthConfig(PROBE_ENV);
  const server = await createApiServer({ pool, migrate: false, env: PROBE_ENV });
  await listen(server);

  try {
    const correlationId = "probe-correlation-gateway-ack-0001";
    const response = await signedJson(
      server.address().port,
      "POST",
      `/api/v1/applications/${APP_ONE.id}/probe-results`,
      passingProbe({ app: APP_ONE, correlationId, serial: "01" }),
      authConfig,
      correlationId,
    );

    assert.equal(response.statusCode, 409);
    assert.deepEqual(response.body.activation.failures, ["gateway_runtime_ack_missing"]);
    assert.equal(pool.apps.get(APP_ONE.id).status, "DNS_OBSERVED");
  } finally {
    await close(server);
  }
});

test("activation rejects probe evidence that does not match persisted gateway ACK versions", async () => {
  const pool = createProbeFakePool();
  const authConfig = await loadProbeAuthConfig(PROBE_ENV);
  const server = await createApiServer({ pool, migrate: false, env: PROBE_ENV });
  await listen(server);

  try {
    const correlationId = "probe-correlation-gateway-ack-mismatch-0001";
    const payload = passingProbe({ app: APP_ONE, correlationId, serial: "01" });
    payload.xds.route_ack_version = "gateway-a-v2";
    payload.sds.gateway_secret_version = "gateway-a-sds-v2";
    const response = await signedJson(
      server.address().port,
      "POST",
      `/api/v1/applications/${APP_ONE.id}/probe-results`,
      payload,
      authConfig,
      correlationId,
    );

    assert.equal(response.statusCode, 409);
    assert.deepEqual(response.body.activation.failures, [
      "xds_runtime_ack_mismatch",
      "sds_runtime_ack_mismatch",
    ]);
    assert.equal(pool.apps.get(APP_ONE.id).status, "DNS_OBSERVED");
  } finally {
    await close(server);
  }
});

test("activation rejects signed evidence until a policy bundle is accepted", async () => {
  const pool = createProbeFakePool({
    policyBundle: null,
  });
  const authConfig = await loadProbeAuthConfig(PROBE_ENV);
  const server = await createApiServer({ pool, migrate: false, env: PROBE_ENV });
  await listen(server);

  try {
    const correlationId = "probe-correlation-policy-missing-0001";
    const response = await signedJson(
      server.address().port,
      "POST",
      `/api/v1/applications/${APP_ONE.id}/probe-results`,
      passingProbe({ app: APP_ONE, correlationId, serial: "01" }),
      authConfig,
      correlationId,
    );

    assert.equal(response.statusCode, 409);
    assert.deepEqual(response.body.activation.failures, ["policy_bundle_missing"]);
    assert.equal(pool.apps.get(APP_ONE.id).status, "DNS_OBSERVED");
  } finally {
    await close(server);
  }
});

test("probe ingestion redacts retained evidence text before dashboard persistence", async () => {
  const pool = createProbeFakePool();
  const authConfig = await loadProbeAuthConfig(PROBE_ENV);
  const server = await createApiServer({ pool, migrate: false, env: PROBE_ENV });
  await listen(server);

  try {
    const correlationId = "probe-correlation-redaction-0001";
    const payload = passingProbe({ app: APP_ONE, correlationId, serial: "01" });
    payload.gateway_certificate.fingerprint256 = "Authorization: Bearer probe-fingerprint-secret";
    payload.gateway_certificate.subject_alt_name = `DNS:${APP_ONE.domain}, URI:client_secret=probe-san-secret`;
    payload.sds.trust_bundle_version = "private_key=probe-sds-key";
    const response = await signedJson(
      server.address().port,
      "POST",
      `/api/v1/applications/${APP_ONE.id}/probe-results`,
      payload,
      authConfig,
      correlationId,
    );

    assert.equal(response.statusCode, 202);
    assert.equal(pool.evidence.length, 1);
    const evidence = pool.evidence[0].evidence;
    assert.match(evidence.gateway_certificate.fingerprint256, /Authorization: Bearer \[REDACTED\]/);
    assert.equal(evidence.sds.trust_bundle_version, "private_key=[REDACTED]");
    assert.doesNotMatch(JSON.stringify([...pool.evidence, ...pool.audits]), /probe-fingerprint-secret|probe-san-secret|probe-sds-key/i);
  } finally {
    await close(server);
  }
});

test("probe runtime uses the scoped signed target and ingestion APIs", async () => {
  const app = { ...APP_ONE, domain: "tenant.hexshield.test" };
  const pool = createProbeFakePool({ apps: [app] });
  const authConfig = await loadProbeAuthConfig(PROBE_ENV);
  const server = await createApiServer({ pool, migrate: false, env: PROBE_ENV });
  await listen(server);

  try {
    const result = await runProbe({
      apiBase: `http://127.0.0.1:${server.address().port}`,
      authConfig,
      caMaterial: "fixture-ca",
      probeDomain: app.domain,
      gatewayRequestFn: async () => ({
        statusCode: 200,
        authorized: true,
        body: {
          host: app.domain,
          service: "hexshield-test-backend",
          client_authorized: true,
          client_subject: "gateway-a.hexshield.test",
          client_cert_header_present: false,
          policy_authorized: true,
        },
        peerCertificate: {
          serialNumber: "01",
          fingerprint256: "fixture-fingerprint",
          subjectaltname: `DNS:${app.domain}`,
          valid_to: "Jul 24 00:00:00 2027 GMT",
        },
      }),
      stateRequestFn: async (url) => (
        url.includes("xds")
          ? {
              body: {
                resources: {
                  listeners: { last_served_version: "gateway-a-v1", authenticated_requests: 1 },
                  routes: { last_served_version: "gateway-a-v1", authenticated_requests: 1 },
                  clusters: { last_served_version: "gateway-a-v1", authenticated_requests: 1 },
                  endpoints: { last_served_version: "gateway-a-v1", authenticated_requests: 1 },
                },
              },
            }
          : {
              body: {
                secrets: {
                  [`${app.domain}/gateway-server`]: { last_ack_version: "gateway-a-sds-v1" },
                  "hexshield.test/backend-trust-bundle": { last_ack_version: "trust-v1" },
                },
              },
            }
      ),
    });

    assert.equal(result.ok, true);
    assert.equal(result.record_status, 202);
    assert.equal(result.activation_status, "ACTIVE");
    assert.equal(pool.evidence.length, 1);
  } finally {
    await close(server);
  }
});

test("probe runtime supports generic HTTP legacy application responses", async () => {
  const app = APP_HTTP;
  const pool = createProbeFakePool({
    apps: [app],
    generationDesiredState: acknowledgedGatewayRuntimeState(app),
    policyBundle: null,
    certificates: [{ application_id: app.id, generation: 1, serial_number: "33" }],
  });
  const authConfig = await loadProbeAuthConfig(PROBE_ENV);
  const server = await createApiServer({ pool, migrate: false, env: PROBE_ENV });
  await listen(server);

  try {
    const result = await runProbe({
      apiBase: `http://127.0.0.1:${server.address().port}`,
      authConfig,
      caMaterial: "fixture-ca",
      probeDomain: app.domain,
      gatewayRequestFn: async (_ca, options) => {
        assert.equal(options.probeDomain, app.domain);
        assert.equal(options.requestPath, "/");
        return {
          statusCode: 307,
          authorized: true,
          body: "<html>HexDNS admin</html>",
          peerCertificate: {
            subjectaltname: `DNS:${app.domain}`,
            valid_to: "2027-07-24T00:00:00.000Z",
            serialNumber: "33",
            fingerprint256: "fixture-fingerprint",
          },
        };
      },
      stateRequestFn: successfulRuntimeState(app),
    });

    assert.equal(result.ok, true);
    assert.equal(result.probe_result, "PASS");
    assert.equal(result.activation_status, "ACTIVE");
    assert.equal(pool.evidence[0].evidence.status_code, 307);
    assert.equal(result.checks.backend_mtls_authorized, true);
    assert.equal(result.checks.access_policy_authorized, true);
  } finally {
    await close(server);
  }
});

test("probe runtime fails closed when gateway lacks access policy authorization evidence", async () => {
  const app = { ...APP_ONE, domain: "tenant.hexshield.test" };
  const pool = createProbeFakePool({ apps: [app] });
  const authConfig = await loadProbeAuthConfig(PROBE_ENV);
  const server = await createApiServer({ pool, migrate: false, env: PROBE_ENV });
  await listen(server);

  try {
    const result = await runProbe({
      apiBase: `http://127.0.0.1:${server.address().port}`,
      authConfig,
      caMaterial: "fixture-ca",
      probeDomain: app.domain,
      gatewayRequestFn: async () => ({
        statusCode: 200,
        authorized: true,
        body: {
          host: app.domain,
          service: "hexshield-test-backend",
          client_authorized: true,
          client_subject: "gateway-a.hexshield.test",
          client_cert_header_present: false,
          policy_authorized: false,
        },
        peerCertificate: {
          serialNumber: "01",
          fingerprint256: "fixture-fingerprint",
          subjectaltname: `DNS:${app.domain}`,
          valid_to: "Jul 24 00:00:00 2027 GMT",
        },
      }),
      stateRequestFn: successfulRuntimeState(app),
    });

    assert.equal(result.ok, false);
    assert.equal(result.probe_result, "FAIL");
    assert.equal(result.record_status, 422);
    assert.equal(result.checks.access_policy_authorized, false);
    assert.equal(pool.apps.get(app.id).status, "DNS_OBSERVED");
  } finally {
    await close(server);
  }
});

test("probe runtime rejects unsafe control endpoints before network use", async () => {
  const authConfig = await loadProbeAuthConfig(PROBE_ENV);
  let downstreamCalls = 0;
  const forbiddenRequest = async () => {
    downstreamCalls += 1;
    throw new Error("probe endpoint validation must fail before downstream requests");
  };
  const base = {
    apiBase: "http://hexshield-api:8080",
    xdsStateEndpoint: "https://hexshield-xds:8083/state",
    sdsStateEndpoint: "https://hexshield-sds:8087/state",
  };
  const cases = [
    [{ apiBase: "ftp://hexshield-api/" }, "probe_api_base_protocol_invalid"],
    [{ apiBase: "https://probe-user:probe-pass@hexshield-api/" }, "probe_api_base_credentials_forbidden"],
    [{ apiBase: "http://hexshield-api:8080/api" }, "probe_api_base_path_forbidden"],
    [{ xdsStateEndpoint: "http://hexshield-xds:8083/state" }, "probe_xds_state_url_protocol_invalid"],
    [{ xdsStateEndpoint: "https://hexshield-xds:8083/status" }, "probe_xds_state_url_path_forbidden"],
    [{ sdsStateEndpoint: "https://hexshield-sds:8087/state?token=unused" }, "probe_sds_state_url_query_forbidden"],
  ];

  for (const [override, error] of cases) {
    const result = await runProbe({
      ...base,
      ...override,
      authConfig,
      caMaterial: "fixture-ca",
      gatewayRequestFn: forbiddenRequest,
      stateRequestFn: forbiddenRequest,
    });
    assert.equal(result.ok, false, error);
    assert.equal(result.error, error);
  }
  assert.equal(downstreamCalls, 0);
});

test("API applies security headers and route-specific JSON media size and timeout limits", async () => {
  const pool = createProbeFakePool();
  const server = await createApiServer({
    pool,
    migrate: false,
    env: {
      HEXSHIELD_AUTH_MODE: "disabled",
      HEXSHIELD_AUTH_REQUIRED: "false",
      HEXSHIELD_AUTH_LAB_OPT_OUT: "true",
      HEXSHIELD_API_JSON_TIMEOUT_MS: "25",
    },
  });
  await listen(server);
  const port = server.address().port;

  try {
    const health = await requestJson(port, "GET", "/healthz");
    assert.equal(health.statusCode, 200);
    assert.equal(health.headers["cache-control"], "no-store");
    assert.equal(health.headers["pragma"], "no-cache");
    assert.equal(health.headers["expires"], "0");
    assert.equal(health.headers["x-content-type-options"], "nosniff");
    assert.equal(health.headers["x-frame-options"], "DENY");
    assert.equal(health.headers["referrer-policy"], "no-referrer");
    assert.equal(health.headers["permissions-policy"], "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
    assert.match(health.headers["content-security-policy"], /frame-ancestors 'none'/);
    assert.match(health.headers["strict-transport-security"], /max-age=31536000/);

    const wrongMedia = await requestRaw(port, {
      method: "POST",
      path: "/api/v1/applications",
      body: Buffer.from("{}"),
      headers: { "content-type": "text/plain" },
    });
    assert.equal(wrongMedia.statusCode, 415);

    const oversized = await requestRaw(port, {
      method: "POST",
      path: "/api/v1/applications",
      body: Buffer.alloc(32 * 1024 + 1, "a"),
      headers: { "content-type": "application/json" },
    });
    assert.equal(oversized.statusCode, 413);

    const timedOut = await requestSlowJson(port, "/api/v1/applications");
    assert.equal(timedOut.statusCode, 408);
  } finally {
    await close(server);
  }
});

test("probe authentication rejects inline secret material and stale signatures", async () => {
  await assert.rejects(
    () => loadProbeAuthConfig({ HEXSHIELD_PROBE_AUTH_SECRET_REF: SECRET_VALUE }),
    /env: or file: reference/,
  );

  const config = await loadProbeAuthConfig(PROBE_ENV);
  const correlationId = "probe-correlation-stale-auth-0001";
  const path = `/api/v1/applications/${APP_ONE.id}/probe-results`;
  const body = passingProbe({ app: APP_ONE, correlationId, serial: "01" });
  const payload = Buffer.from(JSON.stringify(body));
  const headers = createProbeAuthHeaders({
    config,
    method: "POST",
    path,
    body: payload,
    correlationId,
    timestamp: new Date(Date.now() - 60 * 60 * 1000),
  });
  const server = await createApiServer({ pool: createProbeFakePool(), migrate: false, env: PROBE_ENV });
  await listen(server);

  try {
    const response = await requestRaw(server.address().port, {
      method: "POST",
      path,
      body: payload,
      headers: { "content-type": "application/json", ...headers },
    });
    assert.equal(response.statusCode, 401);
  } finally {
    await close(server);
  }
});

test("probe run-once enforces single-flight capacity and request deadline", async () => {
  let releaseProbe;
  const blockedProbe = new Promise((resolve) => {
    releaseProbe = resolve;
  });
  let runs = 0;
  const server = createProbeServer({
    env: {
      HEXSHIELD_PROBE_RUN_TIMEOUT_MS: "100",
      HEXSHIELD_PROBE_MAX_CONCURRENT_RUNS: "1",
    },
    probeRunner: async () => {
      runs += 1;
      await blockedProbe;
      return { ok: true };
    },
  });
  await listen(server);
  const port = server.address().port;

  try {
    const first = requestJson(port, "POST", "/run-once");
    await wait(5);
    const concurrent = await requestJson(port, "POST", "/run-once");
    const timedOut = await first;

    assert.equal(concurrent.statusCode, 429);
    assert.equal(concurrent.body.error, "probe_run_concurrency_limit");
    assert.equal(timedOut.statusCode, 504);
    assert.equal(timedOut.body.error, "probe_run_timeout");
    assert.equal(runs, 1);
  } finally {
    releaseProbe();
    await close(server);
  }
});

test("probe run-once supports a per-application domain override", async () => {
  const requestedDomains = [];
  const server = createProbeServer({
    env: {
      HEXSHIELD_PROBE_DOMAIN: "app.hexshield.test",
    },
    probeRunner: async ({ probeDomain }) => {
      requestedDomains.push(probeDomain);
      return { ok: true, application_domain: probeDomain };
    },
  });
  await listen(server);

  try {
    const override = await requestJson(server.address().port, "POST", "/run-once?domain=DNS.HEXMON.INTERNAL.");
    const fallback = await requestJson(server.address().port, "POST", "/run-once");

    assert.equal(override.statusCode, 202);
    assert.equal(override.body.application_domain, "dns.hexmon.internal");
    assert.equal(fallback.statusCode, 202);
    assert.equal(fallback.body.application_domain, "app.hexshield.test");
    assert.deepEqual(requestedDomains, ["dns.hexmon.internal", "app.hexshield.test"]);
  } finally {
    await close(server);
  }
});

test("probe run-once rejects invalid domain override without running the probe", async () => {
  let runs = 0;
  const server = createProbeServer({
    probeRunner: async () => {
      runs += 1;
      return { ok: true };
    },
  });
  await listen(server);

  try {
    const response = await requestJson(server.address().port, "POST", "/run-once?domain=http://dns.hexmon.internal");

    assert.equal(response.statusCode, 400);
    assert.equal(response.body.error, "probe_run_domain_invalid");
    assert.equal(runs, 0);
  } finally {
    await close(server);
  }
});

test("probe run-once redacts runner output before public response", async () => {
  const server = createProbeServer({
    probeRunner: async () => ({
      ok: false,
      error: "probe failed with Authorization: Bearer probe-secret-token",
      details: {
        password: "probe-password",
        nested: {
          client_secret: "probe-client-secret",
          private_key: "probe-private-key",
        },
      },
    }),
  });
  await listen(server);

  try {
    const response = await requestJson(server.address().port, "POST", "/run-once");
    assert.equal(response.statusCode, 502);
    assert.match(response.body.error, /Authorization: Bearer \[REDACTED\]/);
    assert.equal(response.body.details.password, "[REDACTED]");
    assert.equal(response.body.details.nested.client_secret, "[REDACTED]");
    assert.equal(response.body.details.nested.private_key, "[REDACTED]");
    assert.doesNotMatch(JSON.stringify(response.body), /probe-secret-token|probe-password|probe-client-secret|probe-private-key/i);
  } finally {
    await close(server);
  }
});

test("probe run-once internal failures do not echo secret-like codes", async () => {
  const server = createProbeServer({
    probeRunner: async () => {
      const error = new Error("probe dependency failed");
      error.code = `${"token"}=probe-internal-secret`;
      throw error;
    },
  });
  await listen(server);

  try {
    const response = await requestJson(server.address().port, "POST", "/run-once");
    const serialized = JSON.stringify(response.body);

    assert.equal(response.statusCode, 500);
    assert.equal(response.body.error, "probe_failed");
    assert.equal(response.body.code, "unexpected");
    assert.doesNotMatch(serialized, /probe-internal-secret|Bearer|Authorization|client_secret|private_key/i);
  } finally {
    await close(server);
  }
});

function passingProbe({ app, correlationId, serial }) {
  return {
    result: "PASS",
    application_domain: app.domain,
    generation: app.current_generation,
    correlation_id: correlationId,
    status_code: 200,
    backend_service: "hexshield-test-backend",
    backend_client_subject: "gateway-a.hexshield.test",
    gateway_certificate: {
      serial_number: serial,
      fingerprint256: "fixture-fingerprint",
      subject_alt_name: `DNS:${app.domain}`,
      valid_to: "2027-07-24T00:00:00.000Z",
    },
    xds: {
      version: "gateway-a-v1",
      listener_ack_version: "gateway-a-v1",
      route_ack_version: "gateway-a-v1",
      cluster_ack_version: "gateway-a-v1",
      endpoint_ack_version: "gateway-a-v1",
    },
    sds: { gateway_secret_version: "gateway-a-sds-v1" },
    checks: {
      tls_ok: true,
      certificate_chain_ok: true,
      certificate_san_ok: true,
      certificate_not_expired: true,
      exact_sni_authority_ok: true,
      backend_mtls_authorized: true,
      identity_headers_sanitized: true,
      access_policy_authorized: true,
      xds_generation_ok: true,
      sds_secret_version_ok: true,
    },
  };
}

function successfulRuntimeState(app) {
  return async (url) => (
    url.includes("xds")
      ? {
          body: {
            resources: {
              listeners: { last_served_version: "gateway-a-v1", last_ack_version: "gateway-a-v1" },
              routes: { last_ack_version: "gateway-a-v1" },
              clusters: { last_ack_version: "gateway-a-v1" },
              endpoints: { last_ack_version: "gateway-a-v1" },
            },
          },
        }
      : {
          body: {
            secrets: {
              [`${app.domain}/gateway-server`]: { last_ack_version: "gateway-a-sds-v1" },
              "hexshield.test/backend-trust-bundle": { last_ack_version: "trust-v1" },
            },
          },
        }
  );
}

function createProbeFakePool({
  apps = [APP_ONE, APP_TWO],
  generationStatus = "DNS_OBSERVED",
  generationDesiredState = acknowledgedGatewayRuntimeState(apps[0] ?? APP_ONE),
  policyBundle = acceptedPolicyBundle(),
  certificates = [
    { application_id: APP_ONE.id, generation: 1, serial_number: "01" },
    { application_id: APP_TWO.id, generation: 1, serial_number: "02" },
  ],
} = {}) {
  const state = {
    apps: new Map(apps.map((app) => [app.id, { ...app }])),
    generationStatus,
    certificates,
    evidence: [],
    events: [],
    audits: [],
  };

  const query = async (sql, params = []) => {
    if (sql === "SELECT 1") {
      return { rowCount: 1, rows: [{ "?column?": 1 }] };
    }
    if (sql.includes("FROM applications a") && sql.includes("WHERE a.domain = $1")) {
      const app = [...state.apps.values()].find((candidate) => candidate.domain === params[0]);
      const desiredState = acknowledgedGatewayRuntimeState(app);
      return app
        ? {
            rowCount: 1,
            rows: [{
              id: app.id,
              domain: app.domain,
              current_generation: app.current_generation,
              gateway_cluster: app.gateway_cluster,
              backend_transport_mode: app.backend_transport_mode,
              health_check_path: app.health_check_path ?? "/",
              desired_state: desiredState,
            }],
          }
        : { rowCount: 0, rows: [] };
    }
    if (sql.includes("SELECT * FROM applications WHERE id = $1 FOR UPDATE")) {
      const app = state.apps.get(params[0]);
      return app ? { rowCount: 1, rows: [app] } : { rowCount: 0, rows: [] };
    }
    if (sql.includes("FROM application_generations")) {
      return { rowCount: 1, rows: [{ status: state.generationStatus, desired_state: generationDesiredState }] };
    }
    if (sql.includes("FROM certificate_versions")) {
      const certificate = state.certificates.find((candidate) => (
        candidate.application_id === params[0] && candidate.generation === params[1]
      ));
      return certificate
        ? {
            rowCount: 1,
            rows: [{
              serial_number: certificate.serial_number,
              fingerprint: "fixture-fingerprint",
              not_after: "2027-07-24T00:00:00.000Z",
            }],
          }
        : { rowCount: 0, rows: [] };
    }
    if (sql.includes("FROM policy_bundle_versions")) {
      return policyBundle ? { rowCount: 1, rows: [policyBundle] } : { rowCount: 0, rows: [] };
    }
    if (sql.startsWith("INSERT INTO probe_evidence")) {
      if (state.evidence.some((item) => item.correlation_id === params[3] || item.request_digest === params[4])) {
        const error = new Error("duplicate probe evidence");
        error.code = "23505";
        throw error;
      }
      state.evidence.push({
        application_id: params[0],
        generation: params[1],
        probe_id: params[2],
        correlation_id: params[3],
        request_digest: params[4],
        observed_at: params[5],
        decision: params[6],
        evidence: params[7],
      });
      return { rowCount: 1, rows: [] };
    }
    if (sql.startsWith("INSERT INTO application_activation_events")) {
      state.events.push({ sql, params });
      return { rowCount: 1, rows: [] };
    }
    if (sql.startsWith("UPDATE applications")) {
      const app = state.apps.get(params[0]);
      if (app) {
        if (sql.includes("SET status = 'ACTIVE'")) {
          app.status = "ACTIVE";
        }
        app.last_probe_status = sql.includes("'PASS'") ? "PASS" : "FAIL";
      }
      return { rowCount: app ? 1 : 0, rows: [] };
    }
    if (sql.startsWith("INSERT INTO audit_events")) {
      state.audits.push({ sql, params });
      return { rowCount: 1, rows: [] };
    }
    if (sql.includes("SELECT * FROM applications") || sql.includes("SELECT id FROM applications")) {
      return { rowCount: state.apps.size, rows: [...state.apps.values()] };
    }
    return { rowCount: 0, rows: [] };
  };

  return {
    get apps() {
      return state.apps;
    },
    get evidence() {
      return state.evidence;
    },
    get audits() {
      return state.audits;
    },
    query,
    async connect() {
      return { query, release() {} };
    },
  };
}

function acceptedPolicyBundle() {
  return {
    bundle_version: "policy-v1",
    digest: "c".repeat(64),
    contains_live_opa_evidence: false,
  };
}

function acknowledgedGatewayRuntimeState(app = APP_ONE) {
  return {
    gateway_runtime_ack: {
      status: "GATEWAY_RUNTIME_ACKNOWLEDGED",
      application_id: app.id,
      application_domain: app.domain,
      generation: app.current_generation,
      gateway_cluster: app.gateway_cluster,
      xds: {
        expected_snapshot_version: "gateway-a-v1",
        listener_ack_version: "gateway-a-v1",
        route_ack_version: "gateway-a-v1",
        cluster_ack_version: "gateway-a-v1",
        endpoint_ack_version: "gateway-a-v1",
        acknowledged: true,
        missing_ack_resources: [],
      },
      sds: {
        gateway_secret_name: `${app.domain}/gateway-server`,
        expected_gateway_secret_version: "gateway-a-sds-v1",
        gateway_ack_version: "gateway-a-sds-v1",
        acknowledged: true,
        missing_ack_secrets: [],
      },
      runtime_verified: false,
    },
  };
}

async function signedJson(port, method, path, body, authConfig, correlationId) {
  return sendPreparedRequest(port, await signedRequest(port, method, path, body, authConfig, correlationId));
}

async function signedRequest(port, method, path, body, authConfig, correlationId) {
  const payload = body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body));
  return {
    port,
    method,
    path,
    body: payload,
    headers: {
      ...(body === undefined ? {} : { "content-type": "application/json" }),
      ...createProbeAuthHeaders({
        config: authConfig,
        method,
        path,
        body: payload,
        correlationId,
      }),
    },
  };
}

function sendPreparedRequest(port, prepared) {
  return requestRaw(port, prepared);
}

function requestJson(port, method, path, body) {
  const payload = body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body));
  return requestRaw(port, {
    method,
    path,
    body: payload,
    headers: body === undefined ? {} : { "content-type": "application/json" },
  });
}

function requestRaw(port, { method, path, body = Buffer.alloc(0), headers = {} }) {
  return new Promise((resolve, reject) => {
    const request = http.request({
      method,
      hostname: "127.0.0.1",
      port,
      path,
      headers: { ...headers, "content-length": body.length },
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8");
      resolve({
        statusCode: response.statusCode,
        headers: response.headers,
        body: text ? JSON.parse(text) : {},
      });
    });
    request.on("error", reject);
    if (body.length > 0) {
      request.write(body);
    }
    request.end();
  });
}

function requestSlowJson(port, path) {
  return new Promise((resolve, reject) => {
    const request = http.request({
      method: "POST",
      hostname: "127.0.0.1",
      port,
      path,
      headers: { "content-type": "application/json", "transfer-encoding": "chunked" },
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      resolve({
        statusCode: response.statusCode,
        body: JSON.parse(Buffer.concat(chunks).toString("utf8")),
      });
      request.destroy();
    });
    request.on("error", reject);
    request.write("{");
  });
}

function listen(server) {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
}

function close(server) {
  return new Promise((resolve) => server.close(resolve));
}

function wait(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}
