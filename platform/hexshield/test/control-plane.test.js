import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { evaluateProbeResult, listApplicationActivations } from "../internal/control-plane/activation.js";
import {
  buildManualDnsRequest,
  createManualDnsObserver,
  evaluateManualDnsObservation,
  queueAutomaticCertificateRequestsAfterDnsObserved,
  reconcileHexDnsApplicationRecord,
  requestHexDnsApplicationRecord,
  requestManualApplicationDns,
  resolveGatewayDnsTarget,
} from "../internal/control-plane/application-dns.js";
import {
  deleteApplication,
  disableApplication,
  enableApplication,
  reconcileApplication,
  registerApplication,
  updateApplication,
  validateApplicationInput,
} from "../internal/control-plane/application-registry.js";
import { checkBackendHealth, runApplicationBackendHealthCheck } from "../internal/control-plane/backend-health.js";
import { persistIssuedCertificate } from "../internal/control-plane/certificates.js";
import { requestHash } from "../internal/control-plane/db.js";
import { normalizePublicCorrelationId, recordIdempotencyConflict } from "../internal/control-plane/idempotency.js";
import { applicationMutationDigest, recordApplicationMutationDenied } from "../internal/control-plane/mutation-authorization.js";
import { processOutboxOnce } from "../internal/control-plane/worker.js";
import {
  HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
  HEXDNS_APPLICATION_RECORDS_METHODS,
  createHexDnsApplicationRecordsClient,
} from "../internal/integrations/hexdns/application-records.js";
import {
  createServer,
  dashboardAccessHtml,
  dashboardAddApplicationHtml,
  dashboardApplicationDetailHtml,
  dashboardApplicationsHtml,
  dashboardAuditHtml,
  dashboardCertificatesHtml,
  dashboardDnsHtml,
  dashboardGatewaysHtml,
  dashboardHtml,
  protectedRouteContext,
} from "../services/api/server.js";
import { createHexDnsApplicationRecordReconcileHandler } from "../services/worker/worker.js";

const referenceApp = {
  id: "app-1",
  domain: "app.hexshield.test",
  current_generation: 1,
  gateway_cluster: "gateway-a",
  backend_identity: "backend.hexshield.test",
  backend_url: "https://backend.hexshield.test:9443",
};

test("application registration input accepts the reference app", () => {
  const result = validateApplicationInput({
    domain: "app.hexshield.test",
    environment: "dev",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_identity: "backend.hexshield.test",
    backend_url: "https://backend.hexshield.test:9443",
  });

  assert.equal(result.ok, true);
});

test("application registration rejects implicit HTTP backend URL", () => {
  const result = validateApplicationInput({
    domain: "app.hexshield.test",
    environment: "dev",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_identity: "backend.hexshield.test",
    backend_url: "http://backend.hexshield.test:8080",
  });

  assert.equal(result.ok, false);
  assert.equal(result.statusCode, 400);
  assert.equal(result.code, "backend_transport_mode_required");
});

test("application registration accepts explicit HTTP legacy IP port backend", () => {
  const result = validateApplicationInput({
    name: "HexDNS",
    domain: "dns.hexmon.internal",
    environment: "lab",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_url: "http://192.168.1.101:5173",
    backend_transport_mode: "HTTP_LEGACY",
    health_check_path: "/",
  });

  assert.equal(result.ok, true);
  assert.equal(result.normalized.name, "HexDNS");
  assert.equal(result.normalized.backend_url, "http://192.168.1.101:5173/");
  assert.equal(result.normalized.backend_host, "192.168.1.101");
  assert.equal(result.normalized.backend_port, 5173);
  assert.equal(result.normalized.backend_transport_mode, "HTTP_LEGACY");
});

test("application registration accepts explicit HTTP legacy DNS-name backend", () => {
  const result = validateApplicationInput({
    name: "Grafana",
    domain: "grafana.hexmon.internal",
    environment: "lab",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_url: "http://grafana-backend.hexmon.internal:3000",
    backend_transport_mode: "HTTP_LEGACY",
    health_check_path: "/login",
  });

  assert.equal(result.ok, true);
  assert.equal(result.normalized.name, "Grafana");
  assert.equal(result.normalized.backend_url, "http://grafana-backend.hexmon.internal:3000/");
  assert.equal(result.normalized.backend_host, "grafana-backend.hexmon.internal");
  assert.equal(result.normalized.backend_port, 3000);
  assert.equal(result.normalized.backend_identity, "grafana-backend.hexmon.internal");
  assert.equal(result.normalized.backend_transport_mode, "HTTP_LEGACY");
  assert.equal(result.normalized.health_check_path, "/login");
});

test("application registration accepts arbitrary HTTPS and mTLS backend ports with exact identity", () => {
  const httpsBackend = validateApplicationInput({
    domain: "secure-app.hexmon.internal",
    environment: "lab",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_identity: "secure-backend.hexmon.internal",
    backend_url: "https://secure-backend.hexmon.internal:10443",
    backend_transport_mode: "HTTPS",
  });
  const mtlsBackend = validateApplicationInput({
    domain: "mtls-app.hexmon.internal",
    environment: "lab",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_identity: "mtls-backend.hexmon.internal",
    backend_url: "https://mtls-backend.hexmon.internal:11443",
    backend_transport_mode: "MTLS",
  });

  assert.equal(httpsBackend.ok, true);
  assert.equal(httpsBackend.normalized.backend_url, "https://secure-backend.hexmon.internal:10443/");
  assert.equal(httpsBackend.normalized.backend_port, 10443);
  assert.equal(httpsBackend.normalized.backend_transport_mode, "HTTPS");
  assert.equal(mtlsBackend.ok, true);
  assert.equal(mtlsBackend.normalized.backend_url, "https://mtls-backend.hexmon.internal:11443/");
  assert.equal(mtlsBackend.normalized.backend_port, 11443);
  assert.equal(mtlsBackend.normalized.backend_transport_mode, "MTLS");
});

test("application registration rejects malformed credentialed or identity-mismatched backend URLs", () => {
  const base = {
    domain: "app.hexshield.test",
    environment: "dev",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_identity: "backend.hexshield.test",
  };
  const cases = [
    ["https://", "backend_url_invalid"],
    ["https://backend.hexshield.test@127.0.0.1:9443", "backend_url_credentials_forbidden"],
    ["https://backend.hexshield.test:9443/#fragment", "backend_url_fragment_forbidden"],
    ["https://backend.hexshield.test:9443/?token=unused", "backend_url_query_forbidden"],
    ["https://127.0.0.1:9443", "backend_url_identity_mismatch"],
    ["https://[::1]:9443", "backend_url_host_invalid"],
    ["https://169.254.169.254:9443", "backend_url_identity_mismatch"],
    ["https://backend.hexshield.test.evil.test:9443", "backend_url_identity_mismatch"],
    ["https://other-backend.hexshield.test:9443", "backend_url_identity_mismatch"],
    ["https://backend.hexshield.test:0", "backend_url_port_invalid"],
    ["https://backend.hexshield.test:9443/admin", "backend_url_path_forbidden"],
  ];

  for (const [backendUrl, code] of cases) {
    const result = validateApplicationInput({ ...base, backend_url: backendUrl });
    assert.equal(result.ok, false, backendUrl);
    assert.equal(result.code, code, backendUrl);
  }
});

test("application registration normalizes approved backend URL host and default path", () => {
  const result = validateApplicationInput({
    domain: "app.hexshield.test",
    environment: "DEV",
    site: "Lab",
    gateway_cluster: "Gateway-A",
    backend_identity: "backend.hexshield.test",
    backend_url: "https://Backend.HexShield.Test:9443",
  });

  assert.equal(result.ok, true);
  assert.equal(result.normalized.environment, "dev");
  assert.equal(result.normalized.site, "lab");
  assert.equal(result.normalized.gateway_cluster, "gateway-a");
  assert.equal(result.normalized.backend_url, "https://backend.hexshield.test:9443/");
});

test("application registration rejects unsafe control-plane identifiers", () => {
  const base = {
    domain: "app.hexshield.test",
    environment: "dev",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_identity: "backend.hexshield.test",
    backend_url: "https://backend.hexshield.test:9443",
  };
  const cases = [
    [{ environment: "production" }, "application_environment_invalid"],
    [{ environment: "dev\nops" }, "application_environment_invalid"],
    [{ site: "*" }, "site_invalid"],
    [{ site: "branch/1" }, "site_invalid"],
    [{ site: "-lab" }, "site_invalid"],
    [{ gateway_cluster: "gateway_a" }, "gateway_cluster_invalid"],
    [{ gateway_cluster: "gateway.example" }, "gateway_cluster_invalid"],
    [{ gateway_cluster: "x".repeat(64) }, "gateway_cluster_invalid"],
  ];

  for (const [override, code] of cases) {
    const result = validateApplicationInput({ ...base, ...override });
    assert.equal(result.ok, false, JSON.stringify(override));
    assert.equal(result.code, code, JSON.stringify(override));
  }
});

test("request hash is stable for idempotency checks", () => {
  const payload = { domain: "app.hexshield.test", backend_url: "https://backend.hexshield.test:9443" };
  assert.equal(requestHash(payload), requestHash(payload));
});

test("public correlation IDs are bounded and reject secret-like text", () => {
  assert.equal(normalizePublicCorrelationId("operator-flow-001", () => "fallback"), "operator-flow-001");
  assert.equal(normalizePublicCorrelationId(`${"Bearer"} operator-secret`, () => "fallback"), "fallback");
  assert.equal(normalizePublicCorrelationId("x".repeat(129), () => "fallback"), "fallback");
  assert.equal(normalizePublicCorrelationId("../bad", () => "fallback"), "fallback");
});

test("application mutation denial audit stores redacted metadata and fails closed", async () => {
  const pool = createMutationDeniedAuditPool();
  await recordApplicationMutationDenied(pool, {
    actor: "operator@example.test",
    correlationId: "mutation-denied-correlation",
    application: {
      id: "11111111-1111-4111-8111-111111111111",
      domain: "app.hexshield.test",
    },
    action: "manual_dns.request",
    resource: "application:11111111-1111-4111-8111-111111111111:generation:1",
    generation: 1,
    contentDigest: "a".repeat(64),
    authorizationResult: {
      code: "approval_required",
      reason: "APPROVAL_REQUIRED",
    },
  });

  assert.equal(pool.audits.length, 1);
  assert.equal(pool.audits[0].action, "application.mutation_denied");
  assert.equal(pool.audits[0].actor, "operator@example.test");
  assert.equal(pool.audits[0].correlation_id, "mutation-denied-correlation");
  assert.equal(pool.audits[0].application_id, "11111111-1111-4111-8111-111111111111");
  assert.deepEqual(pool.audits[0].details, {
    outcome: "denied",
    action: "manual_dns.request",
    resource: "application:11111111-1111-4111-8111-111111111111:generation:1",
    generation: 1,
    code: "approval_required",
    reason: "APPROVAL_REQUIRED",
    content_digest: "a".repeat(64),
  });
  assert.doesNotMatch(JSON.stringify(pool.audits), /backend_url|idempotency|approved_by|Authorization|Bearer|cookie|private_key/i);

  await assert.rejects(
    () => recordApplicationMutationDenied(createMutationDeniedAuditPool({ failAudit: true }), {
      actor: "operator@example.test",
      correlationId: "mutation-denied-correlation",
      action: "certificate.request",
      resource: "application:app-1:generation:1",
      generation: 1,
      contentDigest: "b".repeat(64),
      authorizationResult: { code: "site_scope_denied", reason: "SITE_SCOPE_DENIED" },
    }),
    { code: "application_mutation_denial_audit_persistence_failed" },
  );
});

test("idempotency conflict audit stores redacted metadata and fails closed", async () => {
  const pool = createMutationDeniedAuditPool();
  await recordIdempotencyConflict(pool, {
    actor: "operator@example.test",
    correlationId: "idempotency-conflict-correlation",
    applicationId: "11111111-1111-4111-8111-111111111111",
    action: "manual_dns.request",
    resource: "application:11111111-1111-4111-8111-111111111111:generation:1",
    generation: 1,
  });

  assert.equal(pool.audits.length, 1);
  assert.equal(pool.audits[0].action, "application.idempotency_conflict");
  assert.equal(pool.audits[0].actor, "operator@example.test");
  assert.equal(pool.audits[0].correlation_id, "idempotency-conflict-correlation");
  assert.equal(pool.audits[0].application_id, "11111111-1111-4111-8111-111111111111");
  assert.deepEqual(pool.audits[0].details, {
    outcome: "conflict",
    code: "idempotency_key_conflict",
    reason: "IDEMPOTENCY_KEY_CONFLICT",
    action: "manual_dns.request",
    resource: "application:11111111-1111-4111-8111-111111111111:generation:1",
    generation: 1,
  });
  assert.doesNotMatch(JSON.stringify(pool.audits), /idempotency-key|request_hash|response_body|backend_url|Authorization|Bearer|cookie|private_key/i);

  await assert.rejects(
    () => recordIdempotencyConflict(createMutationDeniedAuditPool({ failAudit: true }), {
      actor: "operator@example.test",
      correlationId: "idempotency-conflict-correlation",
      action: "certificate.request",
      resource: "application:app-1:generation:1",
      generation: 1,
    }),
    { code: "idempotency_conflict_audit_persistence_failed" },
  );
});

test("application registration binds idempotency and audit to authenticated actor", async () => {
  const pool = createRegistrationFakePool();
  const input = {
    domain: "actor.hexshield.test",
    environment: "dev",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_identity: "backend.hexshield.test",
    backend_url: "https://backend.hexshield.test/",
  };
  const headers = {
    "idempotency-key": "actor-registration-001",
    "x-correlation-id": "actor-registration-correlation",
  };

  const first = await registerApplication(pool, input, headers, { actor: "operator@example.test" });
  assert.equal(first.statusCode, 201);
  assert.equal(first.body.certificate_request.subject, "actor.hexshield.test");
  assert.equal(first.body.certificate_request.status, "REQUESTED");
  assert.equal(pool.certificateRequests.length, 1);
  assert.equal(pool.outbox.find((event) => event.topic === "certificate.requested").payload.application_generation, 1);
  assert.equal(pool.audits[0].actor, "operator@example.test");

  const replay = await registerApplication(pool, input, headers, { actor: "operator@example.test" });
  assert.equal(replay.statusCode, 201);
  assert.deepEqual(replay.body, first.body);

  const conflictingReplay = await registerApplication(pool, {
    ...input,
    site: "branch",
  }, headers, { actor: "operator@example.test" });
  assert.equal(conflictingReplay.statusCode, 409);
  assert.equal(conflictingReplay.body.code, "idempotency_key_conflict");
  const conflictAudit = pool.audits.find((event) => event.action === "application.idempotency_conflict");
  assert.equal(conflictAudit.actor, "operator@example.test");
  assert.equal(conflictAudit.correlation_id, "actor-registration-correlation");
  assert.equal(conflictAudit.application_id, null);
  assert.equal(conflictAudit.details.action, "applications.register");
  assert.equal(conflictAudit.details.resource, "application:actor.hexshield.test:generation:1");
  assert.equal(conflictAudit.details.generation, 1);
  assert.doesNotMatch(JSON.stringify(conflictAudit), /actor-registration-001|request_hash|response_body|backend_url|https:\/\/backend\.hexshield\.test|Authorization|Bearer|cookie/i);

  const crossActorDuplicateDomain = await registerApplication(pool, input, headers, { actor: "viewer@example.test" });
  assert.equal(crossActorDuplicateDomain.statusCode, 409);
  assert.equal(crossActorDuplicateDomain.body.code, "application_domain_conflict");

  const crossActorDifferentResource = await registerApplication(pool, {
    ...input,
    domain: "actor-two.hexshield.test",
  }, headers, { actor: "viewer@example.test" });
  assert.equal(crossActorDifferentResource.statusCode, 201);
  assert.equal(pool.audits.at(-1).actor, "viewer@example.test");
  assert.equal(pool.applications.length, 2);
  assert.equal(pool.idempotency.size, 2);
});

test("application lifecycle API updates backend config and queues gateway reconciliation", async () => {
  const pool = createApplicationLifecycleFakePool();
  pool.app.last_probe_at = "2026-08-05T00:00:00.000Z";
  pool.app.last_probe_status = "PASS";
  pool.app.last_probe_summary = { result: "previous generation" };
  pool.app.last_backend_health_at = "2026-08-05T00:00:00.000Z";
  pool.app.last_backend_health_status = "PASS";
  pool.app.last_backend_health_summary = { status: "previous generation" };
  const input = {
    name: "HexDNS",
    backend_url: "http://192.168.1.101:5173",
    backend_transport_mode: "HTTP_LEGACY",
    health_check_path: "/",
  };
  const headers = {
    "idempotency-key": "app-lifecycle-update-001",
    "x-correlation-id": "app-lifecycle-correlation-001",
  };

  const result = await updateApplication(pool, referenceApp.id, input, headers, { actor: "operator@example.test" });
  const replay = await updateApplication(pool, referenceApp.id, input, headers, { actor: "operator@example.test" });

  assert.equal(result.statusCode, 200);
  assert.equal(replay.statusCode, 200);
  assert.deepEqual(replay.body, result.body);
  assert.equal(result.body.application.name, "HexDNS");
  assert.equal(result.body.application.backend_host, "192.168.1.101");
  assert.equal(result.body.application.backend_port, 5173);
  assert.equal(result.body.application.backend_transport_mode, "HTTP_LEGACY");
  assert.equal(result.body.application.current_generation, 2);
  assert.equal(result.body.application.last_probe_status, null);
  assert.deepEqual(result.body.application.last_probe_summary, {});
  assert.equal(result.body.application.last_backend_health_status, null);
  assert.deepEqual(result.body.application.last_backend_health_summary, {});
  assert.deepEqual(pool.outbox.map((event) => event.topic), ["application.registered", "certificate.requested"]);
  assert.equal(result.body.certificate_reconcile.queued, true);
  assert.equal(result.body.certificate_reconcile.reason, "certificate_request_queued");
  assert.equal(pool.certificateRequests.at(-1).application_generation, 2);
  assert.equal(pool.generations.at(-1).status, "VALIDATED");
  assert.equal(pool.audits.at(-1).action, "application.updated");
  assert.doesNotMatch(JSON.stringify({ result, pool }), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("application lifecycle API records previous gateway cluster on gateway move", async () => {
  const pool = createApplicationLifecycleFakePool();
  const result = await updateApplication(pool, referenceApp.id, {
    gateway_cluster: "gateway-b",
  }, {
    "idempotency-key": "app-lifecycle-gateway-move-001",
    "x-correlation-id": "app-lifecycle-gateway-move-correlation-001",
  }, { actor: "operator@example.test" });

  assert.equal(result.statusCode, 200);
  assert.equal(result.body.application.gateway_cluster, "gateway-b");
  assert.equal(pool.outbox[0].topic, "application.registered");
  assert.equal(pool.outbox[0].payload.previous_gateway_cluster, "gateway-a");
  assert.equal(pool.outbox[0].payload.generation, 2);
  assert.equal(pool.audits.find((event) => event.action === "application.updated").details.previous_gateway_cluster, "gateway-a");
  assert.equal(pool.audits.find((event) => event.action === "application.updated").details.gateway_cluster, "gateway-b");
  assert.doesNotMatch(JSON.stringify({ result, pool }), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("application lifecycle API disable enable delete and reconcile are audited idempotent mutations", async () => {
  const pool = createApplicationLifecycleFakePool();
  const disable = await disableApplication(pool, referenceApp.id, {}, { "idempotency-key": "app-disable-001" });
  const enable = await enableApplication(pool, referenceApp.id, {}, { "idempotency-key": "app-enable-001" });
  const reconcile = await reconcileApplication(pool, referenceApp.id, {}, { "idempotency-key": "app-reconcile-001" });
  const remove = await deleteApplication(pool, referenceApp.id, {}, { "idempotency-key": "app-delete-001" });

  assert.equal(disable.statusCode, 202);
  assert.equal(disable.body.application.status, "DISABLED");
  assert.equal(enable.statusCode, 202);
  assert.equal(enable.body.application.status, "VALIDATED");
  assert.equal(reconcile.statusCode, 202);
  assert.equal(remove.statusCode, 202);
  assert.equal(remove.body.application.status, "DELETED");
  assert.deepEqual(pool.outbox.map((event) => event.topic), [
    "application.disabled",
    "application.registered",
    "certificate.requested",
    "application.registered",
    "application.deleted",
  ]);
  assert.deepEqual(pool.audits.map((event) => event.action), [
    "application.disabled",
    "certificate.reconcile_requested",
    "application.enabled",
    "application.reconcile_requested",
    "application.deleted",
  ]);
  assert.equal(pool.app.current_generation, 4);
});

test("application reconcile reuses existing automatic certificate request without duplication", async () => {
  const pool = createApplicationLifecycleFakePool({
    certificateRequests: [{
      id: "existing-certificate-request-1",
      application_id: referenceApp.id,
      application_generation: 1,
      profile_id: "gateway-server",
      identity_type: "dns",
      identity_id: referenceApp.domain,
      subject: referenceApp.domain,
      sans: [referenceApp.domain],
      status: "REQUESTED",
      correlation_id: "initial-registration-correlation",
      idempotency_key: "initial-registration-key:auto-certificate",
      created_at: "2026-08-06T00:00:00.000Z",
      updated_at: "2026-08-06T00:00:00.000Z",
    }],
  });

  const reconcile = await reconcileApplication(pool, referenceApp.id, {}, {
    "idempotency-key": "app-reconcile-existing-cert-001",
    "x-correlation-id": "app-reconcile-existing-cert-correlation",
  });

  assert.equal(reconcile.statusCode, 202);
  assert.equal(reconcile.body.certificate_reconcile.queued, true);
  assert.equal(reconcile.body.certificate_reconcile.request_id, "existing-certificate-request-1");
  assert.equal(reconcile.body.certificate_reconcile.reason, "certificate_request_queued");
  assert.equal(pool.certificateRequests.length, 1);
  assert.deepEqual(pool.outbox.map((event) => [event.topic, event.aggregate_id]), [
    ["application.registered", referenceApp.id],
    ["certificate.requested", "existing-certificate-request-1"],
  ]);
  assert.equal(pool.audits.at(-2).action, "certificate.reconcile_requested");
  assert.equal(pool.audits.at(-1).action, "application.reconcile_requested");
});

test("backend health check records reachable HTTP legacy backend without secret material", async () => {
  const pool = createBackendHealthFakePool();
  const backendHealthClient = {
    enabled: true,
    async check(application) {
      assert.equal(application.backend_url, "http://192.168.1.101:5173/");
      return {
        ok: true,
        status_code: 200,
        duration_ms: 12,
        endpoint: "http://192.168.1.101:5173/",
        response_bytes: 128,
        retryable: false,
        error_code: null,
      };
    },
  };

  const result = await runApplicationBackendHealthCheck(pool, pool.app.id, {
    generation: 1,
    actor: "worker",
    correlationId: "backend-health-ok-001",
    backendHealthClient,
  });

  assert.equal(result.statusCode, 202);
  assert.equal(result.body.backend_health.status, "PASS");
  assert.equal(pool.app.last_backend_health_status, "PASS");
  assert.equal(pool.events[0].event_type, "backend_health_check");
  assert.equal(pool.events[0].status, "BACKEND_HEALTHY");
  assert.equal(pool.audits[0].action, "application.backend_health_checked");
  assert.equal(pool.audits[0].details.status_code, 200);
  assert.doesNotMatch(JSON.stringify({ result, pool }), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("backend health check records unreachable backend with stable retryable evidence", async () => {
  const pool = createBackendHealthFakePool();
  const backendHealthClient = {
    enabled: true,
    async check() {
      return {
        ok: false,
        status_code: null,
        duration_ms: 30,
        endpoint: "http://192.168.1.101:5173/",
        response_bytes: 0,
        retryable: true,
        error_code: "econnrefused",
      };
    },
  };

  const result = await runApplicationBackendHealthCheck(pool, pool.app.id, {
    generation: 1,
    actor: "worker",
    correlationId: "backend-health-fail-001",
    backendHealthClient,
  });

  assert.equal(result.statusCode, 503);
  assert.equal(result.body.backend_health.status, "FAIL");
  assert.equal(result.body.backend_health.retryable, true);
  assert.equal(pool.app.last_backend_health_status, "FAIL");
  assert.equal(pool.app.status, "BACKEND_UNREACHABLE");
  assert.equal(pool.events[0].status, "BACKEND_UNREACHABLE");
  assert.equal(pool.audits[0].details.error_code, "econnrefused");
  assert.doesNotMatch(JSON.stringify({ result, pool }), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("backend health failure does not overwrite unresolved DNS failure state", async () => {
  const pool = createBackendHealthFakePool();
  pool.app.status = "FAILED";
  const backendHealthClient = {
    enabled: true,
    async check() {
      return {
        ok: false,
        status_code: null,
        duration_ms: 30,
        endpoint: "http://192.168.1.101:5173/",
        response_bytes: 0,
        retryable: true,
        error_code: "econnrefused",
      };
    },
  };

  const result = await runApplicationBackendHealthCheck(pool, pool.app.id, {
    generation: 1,
    actor: "worker",
    correlationId: "backend-health-preserve-dns-failure",
    backendHealthClient,
  });

  assert.equal(result.statusCode, 503);
  assert.equal(pool.app.last_backend_health_status, "FAIL");
  assert.equal(pool.app.status, "FAILED");
  assert.equal(pool.events[0].status, "BACKEND_UNREACHABLE");
});

test("certificate persistence records activation evidence for the application identity", async () => {
  const client = createCertificatePersistenceFakeClient();
  const certificate = await persistIssuedCertificate(client, {
    id: "cert-request-1",
    application_id: referenceApp.id,
    application_generation: 1,
    profile_id: "gateway-server",
    identity_id: "dns.hexmon.internal",
    correlation_id: "cert-issued-001",
  }, {
    keyReference: "file:/var/lib/hexshield/pki/requests/cert-request-1/gateway-server.key",
    issuer: "step-ca",
    serialNumber: "serial-hex-dns",
    fingerprint: "fingerprint-hex-dns",
    subject: "dns.hexmon.internal",
    sans: ["dns.hexmon.internal"],
    notBefore: "2026-08-08T00:00:00.000Z",
    notAfter: "2026-11-06T00:00:00.000Z",
    trustBundleVersion: "trust-v1",
    certificatePath: "/var/lib/hexshield/pki/requests/cert-request-1/gateway-server.crt",
    chainPath: "/var/lib/hexshield/pki/requests/cert-request-1/gateway-server-chain.pem",
    liveCertificatePath: "/var/lib/hexshield/pki/live/dns.hexmon.internal/.generations/gateway-server-1/gateway-server.crt",
    liveKeyPath: "/var/lib/hexshield/pki/live/dns.hexmon.internal/.generations/gateway-server-1/gateway-server.key",
    issuedAt: "2026-08-08T00:00:00.000Z",
  });

  assert.equal(certificate.application_id, referenceApp.id);
  assert.equal(certificate.key_reference, "file:/var/lib/hexshield/pki/live/dns.hexmon.internal/.generations/gateway-server-1/gateway-server.key");
  assert.equal(certificate.certificate_pem_path, "/var/lib/hexshield/pki/live/dns.hexmon.internal/.generations/gateway-server-1/gateway-server.crt");
  assert.equal(certificate.chain_pem_path, "/var/lib/hexshield/pki/live/dns.hexmon.internal/.generations/gateway-server-1/gateway-server.crt");
  assert.equal(client.certificateRequests[0].key_reference, "file:/var/lib/hexshield/pki/live/dns.hexmon.internal/.generations/gateway-server-1/gateway-server.key");
  assert.equal(client.activationEvents.length, 1);
  assert.equal(client.activationEvents[0].event_type, "certificate_issued");
  assert.equal(client.activationEvents[0].status, "CERTIFICATE_ISSUED");
  assert.equal(client.activationEvents[0].evidence.gateway_secret_name, "dns.hexmon.internal/gateway-server");
  assert.equal(client.generationDesiredState.certificate.status, "CERTIFICATE_ISSUED");
  assert.equal(client.applicationStatus, "CERTIFICATE_ISSUED");
  assert.doesNotMatch(JSON.stringify(client), /PRIVATE KEY|Authorization|Bearer|client_secret|dns01-challenge-value/i);
});

test("backend health checker uses configured health path and bounded public evidence", async () => {
  const result = await checkBackendHealth({
    domain: "dns.hexmon.internal",
    backend_url: "http://192.168.1.101:5173/",
    health_check_path: "/healthz",
    backend_transport_mode: "HTTP_LEGACY",
  }, {
    requestFn: async (url, options) => {
      assert.equal(url.toString(), "http://192.168.1.101:5173/healthz");
      assert.equal(options.timeoutMs, 3000);
      assert.equal(options.authority, "dns.hexmon.internal");
      return { statusCode: 204, responseBytes: 0 };
    },
  });

  assert.equal(result.ok, true);
  assert.equal(result.endpoint, "http://192.168.1.101:5173/healthz");
  assert.equal(result.status_code, 204);
  assert.equal(result.error_code, null);
});

test("application registration sanitizes secret-like correlation header before persistence", async () => {
  const pool = createRegistrationFakePool();
  const input = {
    domain: "correlation.hexshield.test",
    environment: "dev",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_identity: "backend.hexshield.test",
    backend_url: "https://backend.hexshield.test/",
  };
  const headers = {
    "idempotency-key": "safe-correlation-registration-001",
    "x-correlation-id": `${"Bearer"} correlation-header-secret`,
  };

  const result = await registerApplication(pool, input, headers, { actor: "operator@example.test" });

  assert.equal(result.statusCode, 201);
  assert.match(result.body.correlation_id, /^[0-9a-f-]{36}$/);
  assert.notEqual(result.body.correlation_id, headers["x-correlation-id"]);
  assert.equal(pool.audits[0].correlation_id, result.body.correlation_id);
  assert.doesNotMatch(JSON.stringify([result.body, ...pool.audits]), /correlation-header-secret|Bearer|Authorization|client_secret|private_key/i);
});

test("production application registration requires scoped maker checker approval", async () => {
  const pool = createRegistrationFakePool();
  const input = {
    domain: "secure.hexshield.test",
    environment: "prod",
    site: "hq",
    gateway_cluster: "gateway-a",
    backend_identity: "secure-backend.hexshield.test",
    backend_url: "https://secure-backend.hexshield.test/",
  };
  const headers = {
    "idempotency-key": "prod-registration-001",
    "x-correlation-id": "prod-registration-correlation",
  };
  const authorization = {
    application_domains: ["secure.hexshield.test"],
    environments: ["prod"],
    sites: ["hq"],
    approval_subjects: ["approver@example.test"],
  };
  const validation = validateApplicationInput(input);
  assert.equal(validation.ok, true);
  const normalized = {
    domain: input.domain.toLowerCase(),
    name: validation.normalized.name,
    environment: validation.normalized.environment,
    site: validation.normalized.site,
    gateway_cluster: validation.normalized.gateway_cluster,
    backend_identity: validation.normalized.backend_identity,
    backend_url: validation.normalized.backend_url,
    backend_scheme: validation.normalized.backend_scheme,
    backend_host: validation.normalized.backend_host,
    backend_port: validation.normalized.backend_port,
    backend_transport_mode: validation.normalized.backend_transport_mode,
    health_check_path: validation.normalized.health_check_path,
    backend_isolation_mode: validation.normalized.backend_isolation_mode,
  };
  const approvalBase = {
    approved_by: "approver@example.test",
    approved_at: "2026-01-01T00:00:00.000Z",
    expires_at: "2099-08-06T00:00:00.000Z",
    approval_reference: "CAB-2026-APP-001",
    action: "applications.register",
    resource: "application:secure.hexshield.test:generation:1",
    generation: 1,
    content_digest: applicationMutationDigest({
      action: "applications.register",
      application: normalized,
      generation: 1,
      request: normalized,
    }),
  };

  const missingApproval = await registerApplication(pool, input, headers, {
    actor: "operator@example.test",
    authorization,
  });
  assert.equal(missingApproval.statusCode, 403);
  assert.equal(missingApproval.body.code, "approval_required");
  assert.equal(pool.applications.length, 0);

  const selfApproval = await registerApplication(pool, { ...input, approval: { ...approvalBase, approved_by: "operator@example.test" } }, headers, {
    actor: "operator@example.test",
    authorization,
  });
  assert.equal(selfApproval.statusCode, 403);
  assert.equal(selfApproval.body.code, "approval_self_approval_forbidden");
  assert.equal(pool.applications.length, 0);

  const missingReference = await registerApplication(pool, { ...input, approval: { ...approvalBase, approval_reference: "" } }, headers, {
    actor: "operator@example.test",
    authorization,
  });
  assert.equal(missingReference.statusCode, 403);
  assert.equal(missingReference.body.code, "approval_metadata_invalid");
  assert.equal(pool.applications.length, 0);

  const looseTimestamp = await registerApplication(pool, { ...input, approval: { ...approvalBase, approved_at: "2026-01-01" } }, headers, {
    actor: "operator@example.test",
    authorization,
  });
  assert.equal(looseTimestamp.statusCode, 403);
  assert.equal(looseTimestamp.body.code, "approval_metadata_invalid");
  assert.equal(pool.applications.length, 0);

  const expiredApproval = await registerApplication(pool, { ...input, approval: { ...approvalBase, expires_at: "2026-01-02T00:00:00.000Z" } }, headers, {
    actor: "operator@example.test",
    authorization,
  });
  assert.equal(expiredApproval.statusCode, 403);
  assert.equal(expiredApproval.body.code, "approval_not_current");
  assert.equal(pool.applications.length, 0);

  const wrongSite = await registerApplication(pool, { ...input, approval: approvalBase }, headers, {
    actor: "operator@example.test",
    authorization: { ...authorization, sites: ["branch"] },
  });
  assert.equal(wrongSite.statusCode, 403);
  assert.equal(wrongSite.body.code, "site_scope_denied");
  assert.equal(pool.applications.length, 0);

  const wrongGeneration = await registerApplication(pool, { ...input, approval: { ...approvalBase, generation: 2 } }, headers, {
    actor: "operator@example.test",
    authorization,
  });
  assert.equal(wrongGeneration.statusCode, 403);
  assert.equal(wrongGeneration.body.code, "approval_generation_mismatch");
  assert.equal(pool.applications.length, 0);

  const wrongDigest = await registerApplication(pool, { ...input, approval: { ...approvalBase, content_digest: "b".repeat(64) } }, headers, {
    actor: "operator@example.test",
    authorization,
  });
  assert.equal(wrongDigest.statusCode, 403);
  assert.equal(wrongDigest.body.code, "approval_content_digest_mismatch");
  assert.equal(pool.applications.length, 0);

  const deniedAudits = pool.audits.filter((event) => event.details.outcome === "denied");
  assert.deepEqual(deniedAudits.map((event) => event.details.code), [
    "approval_required",
    "approval_self_approval_forbidden",
    "approval_metadata_invalid",
    "approval_metadata_invalid",
    "approval_not_current",
    "site_scope_denied",
    "approval_generation_mismatch",
    "approval_content_digest_mismatch",
  ]);
  assert.equal(deniedAudits[0].actor, "operator@example.test");
  assert.equal(deniedAudits[0].correlation_id, "prod-registration-correlation");
  assert.equal(deniedAudits[0].application_id, null);
  assert.equal(deniedAudits[0].details.action, "applications.register");
  assert.equal(deniedAudits[0].details.resource, "application:secure.hexshield.test:generation:1");
  assert.equal(deniedAudits[0].details.generation, 1);
  assert.equal(deniedAudits[0].details.content_digest, approvalBase.content_digest);
  assert.doesNotMatch(JSON.stringify(deniedAudits), /prod-registration-001|backend_url|https:\/\/secure-backend\.hexshield\.test|approved_by|Authorization|Bearer|cookie/i);

  const approved = await registerApplication(pool, { ...input, approval: approvalBase }, headers, {
    actor: "operator@example.test",
    authorization,
  });
  assert.equal(approved.statusCode, 201);
  assert.equal(pool.applications.length, 1);
  const approvedAudit = pool.audits.find((event) => event.details.approval_context);
  assert.equal(approvedAudit.details.approval_context.approved_by, "approver@example.test");
  assert.equal(approvedAudit.details.approval_context.approval_reference_present, true);
  assert.equal(approvedAudit.details.content_digest, approvalBase.content_digest);
  assert.doesNotMatch(JSON.stringify(approvedAudit), /CAB-2026-APP-001/);
});

test("worker outbox no-op returns zero processed events", async () => {
  const pool = {
    connect: async () => ({
      query: async (sql) => {
        if (sql.includes("SELECT * FROM outbox_events")) {
          return { rows: [], rowCount: 0 };
        }
        return { rows: [], rowCount: 0 };
      },
      release: () => {},
    }),
  };

  const result = await processOutboxOnce(pool);
  assert.deepEqual(result, { processed: 0 });
});

test("independent probe evidence gates ACTIVE status", () => {
  const passing = evaluateProbeResult(referenceApp, {
    result: "PASS",
    application_domain: "app.hexshield.test",
    generation: 1,
    status_code: 200,
    backend_service: "hexshield-test-backend",
    backend_client_subject: "gateway-a.hexshield.test",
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
  });
  assert.equal(passing.ok, true);
  assert.equal(passing.status, "ACTIVE");

  const missingBackendIdentity = evaluateProbeResult(referenceApp, {
    result: "PASS",
    application_domain: "app.hexshield.test",
    generation: 1,
    status_code: 200,
    backend_service: "hexshield-test-backend",
    backend_client_subject: "wrong.hexshield.test",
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
  });
  assert.equal(missingBackendIdentity.ok, false);
  assert.equal(missingBackendIdentity.status, "FAILED");
  assert.match(missingBackendIdentity.failures.join(","), /backend_client_subject_mismatch/);

  const missingCertificateEvidence = evaluateProbeResult(referenceApp, {
    result: "PASS",
    application_domain: "app.hexshield.test",
    generation: 1,
    status_code: 200,
    backend_service: "hexshield-test-backend",
    backend_client_subject: "gateway-a.hexshield.test",
    checks: {
      tls_ok: true,
      certificate_chain_ok: true,
      certificate_san_ok: false,
      certificate_not_expired: true,
      exact_sni_authority_ok: true,
      backend_mtls_authorized: true,
      identity_headers_sanitized: true,
      access_policy_authorized: true,
      xds_generation_ok: true,
      sds_secret_version_ok: true,
    },
  });
  assert.equal(missingCertificateEvidence.ok, false);
  assert.match(missingCertificateEvidence.failures.join(","), /certificate_san_ok_missing/);

  const missingPolicyAuthorization = evaluateProbeResult(referenceApp, {
    result: "PASS",
    application_domain: "app.hexshield.test",
    generation: 1,
    status_code: 200,
    backend_service: "hexshield-test-backend",
    backend_client_subject: "gateway-a.hexshield.test",
    checks: {
      tls_ok: true,
      certificate_chain_ok: true,
      certificate_san_ok: true,
      certificate_not_expired: true,
      exact_sni_authority_ok: true,
      backend_mtls_authorized: true,
      identity_headers_sanitized: true,
      access_policy_authorized: false,
      xds_generation_ok: true,
      sds_secret_version_ok: true,
    },
  });
  assert.equal(missingPolicyAuthorization.ok, false);
  assert.match(missingPolicyAuthorization.failures.join(","), /access_policy_authorized_missing/);

  const httpLegacyApplication = {
    ...referenceApp,
    domain: "dns.hexmon.internal",
    backend_scheme: "http",
    backend_transport_mode: "HTTP_LEGACY",
    backend_identity: null,
  };
  const httpLegacyProbe = evaluateProbeResult(httpLegacyApplication, {
    result: "PASS",
    application_domain: "dns.hexmon.internal",
    generation: 1,
    status_code: 307,
    backend_service: null,
    backend_client_subject: null,
    checks: {
      tls_ok: true,
      certificate_chain_ok: true,
      certificate_san_ok: true,
      certificate_not_expired: true,
      exact_sni_authority_ok: true,
      backend_mtls_authorized: false,
      identity_headers_sanitized: false,
      access_policy_authorized: false,
      xds_generation_ok: true,
      sds_secret_version_ok: true,
    },
  });
  assert.equal(httpLegacyProbe.ok, true);
  assert.equal(httpLegacyProbe.status, "ACTIVE");
});

test("manual DNS request generates exact HexDNS operator instruction for approved gateway", () => {
  const result = buildManualDnsRequest(referenceApp);

  assert.equal(result.ok, true);
  assert.equal(result.request.mode, "MANUAL_DNS_WITH_INDEPENDENT_VERIFICATION");
  assert.equal(result.request.status, "DNS_MANUAL_ACTION_REQUIRED");
  assert.equal(result.request.provider, "HexDNS");
  assert.deepEqual(result.request.rrset, [
    { type: "CNAME", name: "app.hexshield.test", value: "gateway-a.hexshield.test", ttl: 60 },
  ]);
  assert.match(result.request.operator_instruction, /Create or update app\.hexshield\.test CNAME gateway-a\.hexshield\.test/);
  assert.match(result.request.limitations.join(" "), /did not deploy this application DNS record through the HexDNS API/);
});

test("application DNS target can be configured for a LAN gateway A record", () => {
  const env = {
    HEXSHIELD_GATEWAY_DNS_TARGET_GATEWAY_A_RECORD_TYPE: "A",
    HEXSHIELD_GATEWAY_DNS_TARGET_GATEWAY_A_TARGET: "192.168.1.124",
    HEXSHIELD_GATEWAY_DNS_TARGET_GATEWAY_A_TTL: "60",
  };
  const target = resolveGatewayDnsTarget("gateway-a", { env });
  const result = buildManualDnsRequest(
    {
      ...referenceApp,
      domain: "dns.hexmon.internal",
      backend_identity: "192.168.1.101",
      backend_url: "http://192.168.1.101:5173/",
    },
    {},
    { env },
  );

  assert.deepEqual(target, { record_type: "A", target: "192.168.1.124", ttl: 60 });
  assert.equal(result.ok, true);
  assert.equal(result.request.record_type, "A");
  assert.equal(result.request.target, "192.168.1.124");
  assert.match(result.request.operator_instruction, /dns\.hexmon\.internal A 192\.168\.1\.124/);
});

test("manual DNS request rejects backend targets and unapproved gateway targets", () => {
  const backendTarget = buildManualDnsRequest(referenceApp, { target: "backend.hexshield.test" });
  const unapprovedTarget = buildManualDnsRequest(referenceApp, { target: "other-gateway.hexshield.test" });

  assert.equal(backendTarget.ok, false);
  assert.match(backendTarget.error, /approved Envoy gateway target|must not point at the backend/);
  assert.equal(unapprovedTarget.ok, false);
  assert.match(unapprovedTarget.error, /approved Envoy gateway target/);
});

test("manual DNS observation requires authoritative exact gateway RRset", () => {
  const planned = buildManualDnsRequest(referenceApp).request;
  const passing = evaluateManualDnsObservation(referenceApp, planned, {
    fqdn: "app.hexshield.test",
    record_type: "CNAME",
    values: ["gateway-a.hexshield.test"],
    authoritative: true,
  });
  const backendObserved = evaluateManualDnsObservation(referenceApp, planned, {
    fqdn: "app.hexshield.test",
    record_type: "CNAME",
    values: ["backend.hexshield.test"],
    authoritative: true,
  });

  assert.equal(passing.ok, true);
  assert.equal(passing.status, "DNS_OBSERVED");
  assert.equal(backendObserved.ok, false);
  assert.match(backendObserved.failures.join(","), /target_not_observed/);
  assert.match(backendObserved.failures.join(","), /backend_target_observed/);
});

test("manual DNS observation uses trusted observer evidence instead of caller assertions", () => {
  const planned = buildManualDnsRequest(referenceApp).request;
  const mismatch = evaluateManualDnsObservation(
    referenceApp,
    planned,
    {
      fqdn: "app.hexshield.test",
      record_type: "CNAME",
      values: ["gateway-a.hexshield.test"],
      authoritative: true,
    },
    {
      trustedObservation: {
        fqdn: "app.hexshield.test",
        record_type: "CNAME",
        values: ["backend.hexshield.test"],
        authoritative: true,
        source: "fixture_authoritative_resolver",
        resolver_id: "resolver-fixture",
        observed_at: "2026-08-06T00:00:00.000Z",
      },
    },
  );

  assert.equal(mismatch.ok, false);
  assert.match(mismatch.failures.join(","), /target_not_observed/);
  assert.match(mismatch.failures.join(","), /backend_target_observed/);
  assert.match(mismatch.failures.join(","), /caller_assertion_mismatch/);
  assert.equal(mismatch.observed.source, "fixture_authoritative_resolver");
});

test("manual DNS trusted observer fixture is explicit lab-only runtime wiring", async () => {
  assert.equal(createManualDnsObserver({ HEXSHIELD_MANUAL_DNS_OBSERVER_MODE: "disabled" }), null);
  assert.throws(
    () => createManualDnsObserver({
      HEXSHIELD_MANUAL_DNS_OBSERVER_MODE: "fixture",
      HEXSHIELD_DEPLOYMENT_PROFILE: "prod",
    }),
    /fixture manual DNS observer requires/,
  );
  assert.throws(
    () => createManualDnsObserver({
      HEXSHIELD_MANUAL_DNS_OBSERVER_MODE: "unknown",
      HEXSHIELD_DEPLOYMENT_PROFILE: "lab",
    }),
    /unsupported manual DNS observer mode/,
  );

  const observer = createManualDnsObserver({
    HEXSHIELD_MANUAL_DNS_OBSERVER_MODE: "fixture",
    HEXSHIELD_DEPLOYMENT_PROFILE: "lab",
  });
  const observation = await observer({
    application_id: "app-1",
    generation: 1,
    fqdn: "app.hexshield.test",
    record_type: "CNAME",
    expected_values: ["gateway-a.hexshield.test"],
  });

  assert.equal(observation.ok, true);
  assert.equal(observation.observation.source, "fixture_authoritative_resolver");
  assert.equal(observation.observation.authoritative, true);
  assert.match(observation.observation.evidence_digest, /^[a-f0-9]{64}$/);
});

test("manual DNS trusted observer can verify records through an explicit authoritative resolver", async () => {
  const resolverCalls = [];
  class FakeResolver {
    setServers(servers) {
      resolverCalls.push({ method: "setServers", servers });
    }

    async resolve4(fqdn) {
      resolverCalls.push({ method: "resolve4", fqdn });
      return ["192.168.1.124"];
    }

    async resolveCname(fqdn) {
      resolverCalls.push({ method: "resolveCname", fqdn });
      return ["gateway-a.hexshield.test."];
    }
  }
  const observer = createManualDnsObserver({
    HEXSHIELD_MANUAL_DNS_OBSERVER_MODE: "dns",
    HEXSHIELD_MANUAL_DNS_OBSERVER_SERVERS: "192.168.1.101",
    HEXSHIELD_MANUAL_DNS_OBSERVER_AUTHORITATIVE: "true",
    HEXSHIELD_MANUAL_DNS_OBSERVER_RESOLVER_ID: "hexdns-authoritative-lab",
  }, {
    ResolverClass: FakeResolver,
    now: () => new Date("2026-08-09T00:00:00.000Z"),
  });

  const aObservation = await observer({
    application_id: "app-1",
    generation: 1,
    fqdn: "dns.hexmon.internal",
    record_type: "A",
    expected_values: ["192.168.1.124"],
  });
  const cnameObservation = await observer({
    application_id: "app-2",
    generation: 1,
    fqdn: "grafana.hexmon.internal",
    record_type: "CNAME",
    expected_values: ["gateway-a.hexshield.test"],
  });

  assert.equal(aObservation.ok, true);
  assert.deepEqual(aObservation.observation.values, ["192.168.1.124"]);
  assert.equal(aObservation.observation.authoritative, true);
  assert.equal(aObservation.observation.source, "configured_authoritative_dns_resolver");
  assert.equal(aObservation.observation.resolver_id, "hexdns-authoritative-lab");
  assert.equal(aObservation.observation.observed_at, "2026-08-09T00:00:00.000Z");
  assert.deepEqual(cnameObservation.observation.values, ["gateway-a.hexshield.test"]);
  assert.deepEqual(resolverCalls, [
    { method: "setServers", servers: ["192.168.1.101"] },
    { method: "resolve4", fqdn: "dns.hexmon.internal" },
    { method: "setServers", servers: ["192.168.1.101"] },
    { method: "resolveCname", fqdn: "grafana.hexmon.internal" },
  ]);
  assert.doesNotMatch(JSON.stringify({ aObservation, cnameObservation, resolverCalls }), /Authorization|Bearer|hexdns_tok|PRIVATE KEY|password/i);
});

test("manual DNS resolver observer fails closed without explicit trusted authoritative configuration", () => {
  assert.throws(
    () => createManualDnsObserver({
      HEXSHIELD_MANUAL_DNS_OBSERVER_MODE: "dns",
      HEXSHIELD_MANUAL_DNS_OBSERVER_AUTHORITATIVE: "true",
    }),
    /HEXSHIELD_MANUAL_DNS_OBSERVER_SERVERS/,
  );
  assert.throws(
    () => createManualDnsObserver({
      HEXSHIELD_MANUAL_DNS_OBSERVER_MODE: "dns",
      HEXSHIELD_MANUAL_DNS_OBSERVER_SERVERS: "192.168.1.101",
    }),
    /HEXSHIELD_MANUAL_DNS_OBSERVER_AUTHORITATIVE=true/,
  );
});

test("DNS observed queues pending automatic certificate requests once", async () => {
  const certificateRequestId = "44444444-4444-4444-8444-444444444444";
  const queries = [];
  const outbox = [];
  const audits = [];
  const client = {
    async query(sql, params = []) {
      queries.push({ sql, params });
      if (sql.includes("FROM certificate_requests cr")) {
        return { rowCount: 1, rows: [{ id: certificateRequestId }] };
      }
      if (sql.startsWith("INSERT INTO outbox_events")) {
        outbox.push({
          aggregate_id: params[0],
          payload: params[1],
        });
        return { rowCount: 1, rows: [] };
      }
      if (sql.startsWith("INSERT INTO audit_events")) {
        audits.push({
          actor: params[0],
          correlation_id: params[1],
          application_id: params[2],
          details: params[3],
        });
        return { rowCount: 1, rows: [] };
      }
      return { rowCount: 0, rows: [] };
    },
  };

  const result = await queueAutomaticCertificateRequestsAfterDnsObserved(client, referenceApp, 3, {
    actor: "worker",
    correlationId: "dns-observed-cert-requeue",
  });

  assert.equal(result.queued, 1);
  assert.deepEqual(result.request_ids, [certificateRequestId]);
  assert.equal(outbox.length, 1);
  assert.equal(outbox[0].aggregate_id, certificateRequestId);
  assert.equal(outbox[0].payload.certificate_request_id, certificateRequestId);
  assert.equal(outbox[0].payload.application_id, referenceApp.id);
  assert.equal(outbox[0].payload.application_generation, 3);
  assert.equal(audits.length, 1);
  assert.equal(audits[0].details.automatic_onboarding, true);
  assert.match(queries[0].sql, /NOT EXISTS/);
  assert.doesNotMatch(JSON.stringify({ outbox, audits }), /Authorization|Bearer|PRIVATE KEY|client_secret/i);
});

test("HexDNS application-record API remains disabled by default", async () => {
  const client = createHexDnsApplicationRecordsClient({ enabled: false });

  assert.equal(client.classification, "BLOCKED_EXTERNAL");
  assert.equal(client.enabled, false);
  assert.deepEqual(client.supported_methods, HEXDNS_APPLICATION_RECORDS_METHODS);
  await assert.rejects(
    () => client.RequestApplicationRecord({ fqdn: "app.hexshield.test" }),
    /HexDNS application-record automation is disabled/,
  );
});

test("HexDNS application-record client honors injected env configuration", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hexshield-app-record-env-"));
  const tokenFile = join(dir, "token");
  const rawToken = "test-hexshield-application-record-token";
  const calls = [];
  try {
    await writeFile(tokenFile, `${rawToken}\n`, "utf8");
    await chmod(tokenFile, 0o600);
    const client = createHexDnsApplicationRecordsClient({
      env: {
        HEXDNS_APPLICATION_RECORDS_ENABLED: "true",
        HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE: tokenFile,
        HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION: HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
      },
      fetchImpl: async (url, options = {}) => {
        calls.push({
          url,
          method: options.method,
          hasAuthorization: String(options.headers?.authorization ?? "").startsWith("Bearer "),
        });
        return jsonResponse({
          data: {
            product: "HexDNS",
            contractVersion: HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
            operations: HEXDNS_APPLICATION_RECORDS_METHODS,
            applicationRecord: {
              completeRRSetRequired: true,
              approvedGatewayVIPRequired: true,
              broadZoneAdministration: false,
            },
          },
        });
      },
    });

    const capabilities = await client.GetCapabilities();

    assert.equal(client.enabled, true);
    assert.equal(capabilities.product, "HexDNS");
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, "/api/v1/integrations/hexshield/capabilities");
    assert.equal(calls[0].method, "GET");
    assert.equal(calls[0].hasAuthorization, true);
    assert.doesNotMatch(JSON.stringify({ capabilities, calls }), new RegExp(rawToken));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("HexDNS application-record control-plane request records pending Agent state without live proof", async () => {
  const pool = createManualDnsFakePool();
  const applicationRecordsClient = createMockApplicationRecordsClient({
    authoritativeVerification: "not_observed",
    agentStatus: "pending_agent_delivery",
  });

  const requested = await requestHexDnsApplicationRecord(pool, "app-1", {
    cname_approved: true,
  }, {
    "idempotency-key": "hexdns-app-record-001",
    "x-correlation-id": "hexdns-app-record-correlation",
  }, {
    applicationRecordsClient,
    actor: "operator",
  });
  const duplicate = await requestHexDnsApplicationRecord(pool, "app-1", {
    cname_approved: true,
  }, {
    "idempotency-key": "hexdns-app-record-001",
    "x-correlation-id": "hexdns-app-record-correlation",
  }, {
    applicationRecordsClient,
    actor: "operator",
  });

  assert.equal(requested.statusCode, 202);
  assert.equal(requested.body.dns_request.mode, "HEXDNS_APPLICATION_RECORD_LIVE");
  assert.equal(requested.body.dns_request.status, "WAITING_HEXDNS_AGENT");
  assert.equal(requested.body.dns_request.contains_live_hexdns_evidence, false);
  assert.equal(requested.body.dns_request.request_accepted_is_live_proof, false);
  assert.equal(requested.body.dns_request.generic_record_crud_substitute_allowed, false);
  assert.equal(requested.body.dns_request.evidence.request.fqdn, "app.hexshield.test");
  assert.equal(requested.body.dns_request.evidence.request.record_type, "CNAME");
  assert.deepEqual(requested.body.dns_request.evidence.request.values, ["gateway-a.hexshield.test"]);
  assert.equal(requested.body.dns_request.evidence.result.change_id, "change-0001");
  assert.equal(applicationRecordsClient.calls.capabilities, 1);
  assert.equal(applicationRecordsClient.calls.requests.length, 1);
  assert.equal(applicationRecordsClient.calls.requests[0].idempotencyKey, "hexdns-app-record-001");
  assert.equal(applicationRecordsClient.calls.requests[0].approvalContext.approvalId, "dev-local-policy");
  assert.equal(pool.app.status, "WAITING_HEXDNS_AGENT");
  assert.equal(pool.events.at(-1).event_type, "hexdns_application_record_request");
  assert.equal(pool.events.at(-1).status, "WAITING_HEXDNS_AGENT");
  assert.equal(pool.audits.at(-1).action, "application.hexdns_application_record_requested");
  assert.equal(pool.outbox.length, 1);
  assert.equal(pool.outbox[0].topic, "hexdns.application_record.reconcile");
  assert.equal(pool.outbox[0].aggregate_id, "app-1");
  assert.equal(pool.outbox[0].payload.change_id, "change-0001");
  assert.equal(pool.outbox[0].payload.request_accepted_is_live_proof, false);
  assert.equal(pool.outbox[0].payload.generic_record_crud_substitute_allowed, false);
  assert.deepEqual(duplicate.body, requested.body);
  assert.equal(applicationRecordsClient.calls.requests.length, 1);
  assert.doesNotMatch(JSON.stringify(requested.body), /Authorization|Bearer|token|PRIVATE KEY/i);
});

test("HexDNS application-record control-plane request persists external Manager gates", async () => {
  const pool = createManualDnsFakePool();
  const applicationRecordsClient = createMockApplicationRecordsClient({
    requestError: Object.assign(new Error("requested object was not found"), {
      code: "hexdns_application_record_zone_not_found",
      status: 404,
      retryable: false,
      classification: "BLOCKED_EXTERNAL",
    }),
  });

  const failed = await requestHexDnsApplicationRecord(pool, "app-1", {
    cname_approved: true,
  }, {
    "idempotency-key": "hexdns-app-record-zone-missing",
    "x-correlation-id": "hexdns-app-record-zone-missing-correlation",
  }, {
    applicationRecordsClient,
    actor: "operator",
  });
  const replayed = await requestHexDnsApplicationRecord(pool, "app-1", {
    cname_approved: true,
  }, {
    "idempotency-key": "hexdns-app-record-zone-missing",
    "x-correlation-id": "hexdns-app-record-zone-missing-correlation",
  }, {
    applicationRecordsClient,
    actor: "operator",
  });

  assert.equal(failed.statusCode, 404);
  assert.equal(failed.body.code, "hexdns_application_record_zone_not_found");
  assert.equal(failed.body.classification, "BLOCKED_EXTERNAL");
  assert.equal(failed.body.retryable, false);
  assert.deepEqual(replayed.body, failed.body);
  assert.equal(applicationRecordsClient.calls.capabilities, 1);
  assert.equal(applicationRecordsClient.calls.requests.length, 1);
  assert.equal(pool.app.status, "FAILED");
  assert.equal(pool.generation.status, "FAILED");
  assert.equal(pool.events.at(-1).event_type, "hexdns_application_record_request");
  assert.equal(pool.events.at(-1).status, "FAILED");
  assert.equal(pool.events.at(-1).evidence.failure.code, "hexdns_application_record_zone_not_found");
  assert.equal(pool.events.at(-1).evidence.failure.external_gate, "hexdns_zone_required");
  assert.equal(pool.events.at(-1).evidence.failure.request_accepted_is_live_proof, false);
  assert.equal(pool.events.at(-1).evidence.failure.generic_record_crud_substitute_allowed, false);
  const activations = await listApplicationActivations(pool);
  assert.equal(
    activations.activations[0].components.dns.next_safe_action,
    "Create the HexDNS zone for this hostname, then retry application DNS",
  );
  assert.equal(
    activations.activations[0].next_safe_action,
    "Create the HexDNS zone for this hostname, then retry application DNS",
  );
  assert.equal(pool.audits.at(-1).action, "application.hexdns_application_record_failed");
  assert.equal(pool.audits.at(-1).details.code, "hexdns_application_record_zone_not_found");
  assert.equal(pool.outbox.length, 0);
  assert.doesNotMatch(JSON.stringify(failed.body), /Authorization|Bearer|token|PRIVATE KEY/i);
  assert.doesNotMatch(JSON.stringify(pool.events), /Authorization|Bearer|token|PRIVATE KEY/i);
});

test("HexDNS application-record control-plane request reports SOA initialization gate", async () => {
  const pool = createManualDnsFakePool();
  const applicationRecordsClient = createMockApplicationRecordsClient({
    requestError: Object.assign(
      new Error("HexShield application-record publication requires an advanceable SOA desired record set"),
      {
        code: "hexdns_application_record_soa_unavailable",
        status: 409,
        retryable: false,
        classification: "BLOCKED_EXTERNAL",
      },
    ),
  });

  const failed = await requestHexDnsApplicationRecord(pool, "app-1", {
    cname_approved: true,
  }, {
    "idempotency-key": "hexdns-app-record-soa-unavailable",
    "x-correlation-id": "hexdns-app-record-soa-correlation",
  }, {
    applicationRecordsClient,
    actor: "operator",
  });

  assert.equal(failed.statusCode, 409);
  assert.equal(failed.body.code, "hexdns_application_record_soa_unavailable");
  assert.equal(failed.body.retryable, false);
  assert.equal(pool.events.at(-1).evidence.failure.external_gate, "hexdns_zone_soa_required");
  const activations = await listApplicationActivations(pool);
  assert.equal(
    activations.activations[0].components.dns.next_safe_action,
    "Initialize the HexDNS zone SOA desired state, then retry application DNS",
  );
  assert.equal(
    activations.activations[0].next_safe_action,
    "Initialize the HexDNS zone SOA desired state, then retry application DNS",
  );
  assert.doesNotMatch(JSON.stringify(failed.body), /Authorization|Bearer|token|PRIVATE KEY/i);
});

test("HexDNS application-record control-plane request rejects stale generation and unavailable live client", async () => {
  const pool = createManualDnsFakePool();
  const unavailable = await requestHexDnsApplicationRecord(pool, "app-1", {
    cname_approved: true,
  }, {
    "idempotency-key": "hexdns-app-record-unavailable",
  }, {
    applicationRecordsClient: createHexDnsApplicationRecordsClient({ enabled: false }),
  });
  const stale = await requestHexDnsApplicationRecord(pool, "app-1", {
    cname_approved: true,
    application_generation: 0,
  }, {
    "idempotency-key": "hexdns-app-record-stale",
  }, {
    applicationRecordsClient: createMockApplicationRecordsClient(),
  });
  const cnameMissingApproval = await requestHexDnsApplicationRecord(pool, "app-1", {}, {
    "idempotency-key": "hexdns-app-record-cname",
  }, {
    applicationRecordsClient: createMockApplicationRecordsClient(),
  });

  assert.equal(unavailable.statusCode, 503);
  assert.equal(unavailable.body.code, "hexdns_application_records_unavailable");
  assert.equal(unavailable.body.generic_record_crud_substitute_allowed, false);
  assert.equal(stale.statusCode, 409);
  assert.equal(stale.body.code, "hexdns_application_record_stale_generation");
  assert.equal(cnameMissingApproval.statusCode, 400);
  assert.equal(cnameMissingApproval.body.code, "hexdns_application_record_cname_approval_required");
  assert.equal(pool.events.length, 0);
});

test("HexDNS application-record reconciliation keeps pending state until authoritative observation", async () => {
  const pool = createManualDnsFakePool();
  const applicationRecordsClient = createMockApplicationRecordsClient({
    requestAgentStatus: "pending_agent_delivery",
    requestAppliedStatus: "not_applied",
    requestAuthoritativeVerification: "not_observed",
    requestConvergenceState: "not_observed",
    agentStatus: "applied",
    appliedStatus: "applied",
    authoritativeVerification: "pending_authoritative_observation",
    convergenceState: "waiting_authoritative_observation",
  });

  const requested = await requestHexDnsApplicationRecord(pool, "app-1", {
    cname_approved: true,
  }, {
    "idempotency-key": "hexdns-app-record-reconcile-pending",
    "x-correlation-id": "hexdns-app-record-reconcile-correlation",
  }, {
    applicationRecordsClient,
    actor: "operator",
  });
  const reconciled = await reconcileHexDnsApplicationRecord(pool, "app-1", {
    application_generation: 1,
  }, {
    applicationRecordsClient,
    actor: "worker",
  });

  assert.equal(requested.statusCode, 202);
  assert.equal(requested.body.dns_request.status, "WAITING_HEXDNS_AGENT");
  assert.equal(reconciled.statusCode, 200);
  assert.equal(reconciled.body.dns_observation.status, "WAITING_AUTHORITATIVE_VERIFICATION");
  assert.equal(reconciled.body.dns_observation.contains_live_hexdns_evidence, false);
  assert.equal(reconciled.body.dns_observation.request_accepted_is_live_proof, false);
  assert.equal(reconciled.body.dns_observation.generic_record_crud_substitute_allowed, false);
  assert.equal(reconciled.body.dns_observation.evidence.request.fqdn, "app.hexshield.test");
  assert.equal(reconciled.body.dns_observation.evidence.result.change_id, "change-0001");
  assert.equal(applicationRecordsClient.calls.changes.length, 1);
  assert.equal(applicationRecordsClient.calls.observedStates.length, 1);
  assert.equal(applicationRecordsClient.calls.authoritativeVerifications.length, 1);
  assert.deepEqual(applicationRecordsClient.calls.authoritativeVerifications[0].filters, {
    fqdn: "app.hexshield.test",
    recordType: "CNAME",
  });
  assert.equal(pool.app.status, "WAITING_AUTHORITATIVE_VERIFICATION");
  assert.equal(pool.events.at(-1).event_type, "hexdns_application_record_observation");
  assert.equal(pool.events.at(-1).status, "WAITING_AUTHORITATIVE_VERIFICATION");
  assert.equal(pool.audits.at(-1).action, "application.hexdns_application_record_reconciled");
  assert.doesNotMatch(JSON.stringify(reconciled.body), /Authorization|Bearer|token|PRIVATE KEY/i);
});

test("HexDNS application-record reconciliation suppresses duplicate waiting observations", async () => {
  const pool = createManualDnsFakePool();
  const applicationRecordsClient = createMockApplicationRecordsClient({
    requestAgentStatus: "pending_agent_delivery",
    requestAppliedStatus: "not_applied",
    requestAuthoritativeVerification: "not_observed",
    requestConvergenceState: "not_observed",
    agentStatus: "pending_agent_delivery",
    appliedStatus: "not_applied",
    authoritativeVerification: "not_observed",
    convergenceState: "not_observed",
  });

  await requestHexDnsApplicationRecord(pool, "app-1", {
    cname_approved: true,
  }, {
    "idempotency-key": "hexdns-app-record-reconcile-dedupe",
    "x-correlation-id": "hexdns-app-record-dedupe-correlation",
  }, {
    applicationRecordsClient,
    actor: "operator",
  });

  const first = await reconcileHexDnsApplicationRecord(pool, "app-1", {
    application_generation: 1,
  }, {
    applicationRecordsClient,
    actor: "worker",
  });
  const eventCountAfterFirst = pool.events.length;
  const auditCountAfterFirst = pool.audits.length;

  const second = await reconcileHexDnsApplicationRecord(pool, "app-1", {
    application_generation: 1,
  }, {
    applicationRecordsClient,
    actor: "worker",
  });

  assert.equal(first.body.dns_observation.status, "WAITING_HEXDNS_AGENT");
  assert.equal(second.body.dns_observation.status, "WAITING_HEXDNS_AGENT");
  assert.equal(second.body.dns_observation.duplicate_observation_suppressed, true);
  assert.equal(pool.events.length, eventCountAfterFirst);
  assert.equal(pool.audits.length, auditCountAfterFirst + 1);
  assert.equal(pool.audits.at(-1).details.duplicate_observation_suppressed, true);
  assert.doesNotMatch(JSON.stringify(second.body), /Authorization|Bearer|token|PRIVATE KEY/i);
});

test("HexDNS application-record reconciliation treats retryable authoritative mismatch as observation wait", async () => {
  const pool = createManualDnsFakePool();
  const applicationRecordsClient = createMockApplicationRecordsClient({
    requestAgentStatus: "pending_agent_delivery",
    requestAppliedStatus: "not_applied",
    requestAuthoritativeVerification: "not_observed",
    requestConvergenceState: "not_observed",
    agentStatus: "agent_state_not_proven_by_observer",
    appliedStatus: "not_applied",
    authoritativeVerification: "mismatch",
    convergenceState: "CONVERGED",
    failureCode: "HEXSHIELD_APP_RECORD_OBSERVED_GENERATION_MISMATCH",
    retryable: true,
  });

  await requestHexDnsApplicationRecord(pool, "app-1", {
    cname_approved: true,
  }, {
    "idempotency-key": "hexdns-app-record-reconcile-mismatch",
    "x-correlation-id": "hexdns-app-record-reconcile-mismatch",
  }, {
    applicationRecordsClient,
    actor: "operator",
  });

  const reconciled = await reconcileHexDnsApplicationRecord(pool, "app-1", {
    application_generation: 1,
  }, {
    applicationRecordsClient,
    actor: "worker",
  });

  assert.equal(reconciled.statusCode, 200);
  assert.equal(reconciled.body.dns_observation.status, "WAITING_AUTHORITATIVE_VERIFICATION");
  assert.equal(reconciled.body.dns_observation.contains_live_hexdns_evidence, false);
  assert.equal(reconciled.body.dns_observation.evidence.authoritative_verification.retryable, true);
  assert.equal(reconciled.body.dns_observation.evidence.authoritative_verification.failure_code, "HEXSHIELD_APP_RECORD_OBSERVED_GENERATION_MISMATCH");
  assert.equal(pool.app.status, "WAITING_AUTHORITATIVE_VERIFICATION");
  assert.equal(pool.events.at(-1).status, "WAITING_AUTHORITATIVE_VERIFICATION");
  assert.doesNotMatch(JSON.stringify(reconciled.body), /Authorization|Bearer|token|PRIVATE KEY/i);
});

test("HexDNS application-record reconciliation does not downgrade observed DNS state", async () => {
  const pool = createManualDnsFakePool();
  const applicationRecordsClient = createMockApplicationRecordsClient({
    requestAgentStatus: "pending_agent_delivery",
    requestAppliedStatus: "not_applied",
    requestAuthoritativeVerification: "not_observed",
    requestConvergenceState: "not_observed",
    agentStatus: "pending_agent_delivery",
    appliedStatus: "not_applied",
    authoritativeVerification: "not_observed",
    convergenceState: "not_observed",
  });

  await requestHexDnsApplicationRecord(pool, "app-1", {
    cname_approved: true,
  }, {
    "idempotency-key": "hexdns-app-record-reconcile-preserve-observed",
    "x-correlation-id": "hexdns-app-record-preserve-observed-correlation",
  }, {
    applicationRecordsClient,
    actor: "operator",
  });
  pool.app.status = "DNS_OBSERVED";
  pool.generation.status = "DNS_OBSERVED";

  const reconciled = await reconcileHexDnsApplicationRecord(pool, "app-1", {
    application_generation: 1,
  }, {
    applicationRecordsClient,
    actor: "worker",
  });

  assert.equal(reconciled.statusCode, 200);
  assert.equal(reconciled.body.dns_observation.status, "WAITING_HEXDNS_AGENT");
  assert.equal(reconciled.body.dns_observation.contains_live_hexdns_evidence, false);
  assert.equal(pool.app.status, "DNS_OBSERVED");
  assert.equal(pool.generation.status, "DNS_OBSERVED");
  assert.equal(pool.events.at(-1).event_type, "hexdns_application_record_observation");
  assert.equal(pool.events.at(-1).status, "WAITING_HEXDNS_AGENT");
  assert.doesNotMatch(JSON.stringify(reconciled.body), /Authorization|Bearer|token|PRIVATE KEY/i);
});

test("HexDNS application-record reconciliation promotes only authoritative observed state", async () => {
  const pool = createManualDnsFakePool();
  const applicationRecordsClient = createMockApplicationRecordsClient({
    requestAgentStatus: "pending_agent_delivery",
    requestAppliedStatus: "not_applied",
    requestAuthoritativeVerification: "not_observed",
    requestConvergenceState: "not_observed",
    requestContainsLiveHexDnsEvidence: false,
    agentStatus: "applied",
    appliedStatus: "applied",
    authoritativeVerification: "observed",
    convergenceState: "converged",
    containsLiveHexDnsEvidence: true,
  });

  await requestHexDnsApplicationRecord(pool, "app-1", {
    cname_approved: true,
  }, {
    "idempotency-key": "hexdns-app-record-reconcile-observed",
    "x-correlation-id": "hexdns-app-record-observed-correlation",
  }, {
    applicationRecordsClient,
    actor: "operator",
  });
  pool.app.status = "WAITING_AUTHORITATIVE_VERIFICATION";

  const reconciled = await reconcileHexDnsApplicationRecord(pool, "app-1", {}, {
    applicationRecordsClient,
    actor: "worker",
  });

  assert.equal(reconciled.statusCode, 202);
  assert.equal(reconciled.body.dns_observation.status, "DNS_OBSERVED");
  assert.equal(reconciled.body.dns_observation.contains_live_hexdns_evidence, true);
  assert.equal(reconciled.body.dns_observation.evidence.authoritative_verification.authoritative_verification, "observed");
  assert.equal(pool.app.status, "DNS_OBSERVED");
  assert.equal(pool.events.at(-1).event_type, "hexdns_application_record_observation");
  assert.equal(pool.events.at(-1).status, "DNS_OBSERVED");
  assert.equal(pool.audits.at(-1).details.contains_live_hexdns_evidence, true);
  assert.doesNotMatch(JSON.stringify(reconciled.body), /Authorization|Bearer|token|PRIVATE KEY/i);
});

test("HexDNS application-record reconciliation rejects missing request and unavailable client", async () => {
  const pool = createManualDnsFakePool();
  const missingRequest = await reconcileHexDnsApplicationRecord(pool, "app-1", {}, {
    applicationRecordsClient: createMockApplicationRecordsClient(),
  });
  const unavailable = await reconcileHexDnsApplicationRecord(pool, "app-1", {}, {
    applicationRecordsClient: createHexDnsApplicationRecordsClient({ enabled: false }),
  });
  const stale = await reconcileHexDnsApplicationRecord(pool, "app-1", {
    application_generation: 0,
  }, {
    applicationRecordsClient: createMockApplicationRecordsClient(),
  });

  assert.equal(missingRequest.statusCode, 409);
  assert.equal(missingRequest.body.code, "hexdns_application_record_request_required");
  assert.equal(unavailable.statusCode, 503);
  assert.equal(unavailable.body.code, "hexdns_application_records_unavailable");
  assert.equal(unavailable.body.generic_record_crud_substitute_allowed, false);
  assert.equal(stale.statusCode, 409);
  assert.equal(stale.body.code, "hexdns_application_record_stale_generation");
  assert.equal(pool.events.length, 0);
});

test("HexDNS application-record worker handler retries pending authoritative state", async () => {
  const pool = createManualDnsFakePool();
  const applicationRecordsClient = createMockApplicationRecordsClient({
    requestAgentStatus: "pending_agent_delivery",
    requestAppliedStatus: "not_applied",
    requestAuthoritativeVerification: "not_observed",
    requestConvergenceState: "not_observed",
    agentStatus: "applied",
    appliedStatus: "applied",
    authoritativeVerification: "pending_authoritative_observation",
    convergenceState: "waiting_authoritative_observation",
  });
  await requestHexDnsApplicationRecord(pool, "app-1", {
    cname_approved: true,
  }, {
    "idempotency-key": "hexdns-app-record-worker-pending",
  }, {
    applicationRecordsClient,
    actor: "operator",
  });
  const handler = createHexDnsApplicationRecordReconcileHandler(pool, applicationRecordsClient);
  const context = createWorkerHandlerContext();

  await assert.rejects(
    () => handler(pool.outbox[0], context),
    (error) => {
      assert.equal(error.code, "hexdns_application_record_authoritative_pending");
      assert.equal(error.retryable, true);
      assert.equal(error.retryDelayMs, 300_000);
      assert.equal(error.maxAttempts, 10_000);
      return true;
    },
  );

  assert.equal(context.sideEffects.length, 1);
  assert.equal(pool.app.status, "WAITING_AUTHORITATIVE_VERIFICATION");
  assert.equal(pool.events.at(-1).event_type, "hexdns_application_record_observation");
  assert.equal(pool.events.at(-1).status, "WAITING_AUTHORITATIVE_VERIFICATION");
});

test("HexDNS application-record worker handler completes after authoritative observation", async () => {
  const pool = createManualDnsFakePool();
  const applicationRecordsClient = createMockApplicationRecordsClient({
    requestAgentStatus: "pending_agent_delivery",
    requestAppliedStatus: "not_applied",
    requestAuthoritativeVerification: "not_observed",
    requestConvergenceState: "not_observed",
    agentStatus: "applied",
    appliedStatus: "applied",
    authoritativeVerification: "observed",
    convergenceState: "converged",
    containsLiveHexDnsEvidence: true,
  });
  await requestHexDnsApplicationRecord(pool, "app-1", {
    cname_approved: true,
  }, {
    "idempotency-key": "hexdns-app-record-worker-observed",
  }, {
    applicationRecordsClient,
    actor: "operator",
  });
  const handler = createHexDnsApplicationRecordReconcileHandler(pool, applicationRecordsClient);
  const context = createWorkerHandlerContext();

  await handler(pool.outbox[0], context);

  assert.equal(context.sideEffects.length, 1);
  assert.equal(context.sideEffects[0].value.statusCode, 202);
  assert.equal(pool.app.status, "DNS_OBSERVED");
  assert.equal(pool.events.at(-1).status, "DNS_OBSERVED");
  assert.doesNotMatch(JSON.stringify(context.sideEffects), /Authorization|Bearer|token|PRIVATE KEY/i);
});

test("HexDNS application-record worker handler runs independent probe after authoritative observation", async () => {
  const pool = createManualDnsFakePool();
  const applicationRecordsClient = createMockApplicationRecordsClient({
    requestAgentStatus: "pending_agent_delivery",
    requestAppliedStatus: "not_applied",
    requestAuthoritativeVerification: "not_observed",
    requestConvergenceState: "not_observed",
    agentStatus: "applied",
    appliedStatus: "applied",
    authoritativeVerification: "observed",
    convergenceState: "converged",
    containsLiveHexDnsEvidence: true,
  });
  const probeRunClient = {
    enabled: true,
    calls: [],
    async runApplicationProbe(target) {
      this.calls.push(target);
      return { statusCode: 202, body: { ok: true, activation_status: "ACTIVE" } };
    },
  };
  await requestHexDnsApplicationRecord(pool, "app-1", {
    cname_approved: true,
  }, {
    "idempotency-key": "hexdns-app-record-worker-observed-probe",
    "x-correlation-id": "dns-observed-probe-001",
  }, {
    applicationRecordsClient,
    actor: "operator",
  });
  const handler = createHexDnsApplicationRecordReconcileHandler(pool, applicationRecordsClient, { probeRunClient });
  const context = createWorkerHandlerContext();

  await handler(pool.outbox[0], context);

  assert.deepEqual(context.sideEffects.map((effect) => effect.effectKey), [
    "hexdns.application_record.reconcile:outbox-1",
    "probe.run:app-1:1",
  ]);
  assert.deepEqual(probeRunClient.calls, [{
    applicationId: "app-1",
    generation: 1,
    domain: "app.hexshield.test",
    correlationId: "dns-observed-probe-001",
  }]);
  assert.equal(pool.app.status, "DNS_OBSERVED");
  assert.equal(pool.events.at(-1).status, "DNS_OBSERVED");
  assert.doesNotMatch(JSON.stringify([context.sideEffects, probeRunClient.calls]), /Authorization|Bearer|token|PRIVATE KEY/i);
});

test("HexDNS application-record worker handler retries probe until activation prerequisites are ready", async () => {
  const pool = createManualDnsFakePool();
  const applicationRecordsClient = createMockApplicationRecordsClient({
    requestAgentStatus: "pending_agent_delivery",
    requestAppliedStatus: "not_applied",
    requestAuthoritativeVerification: "not_observed",
    requestConvergenceState: "not_observed",
    agentStatus: "applied",
    appliedStatus: "applied",
    authoritativeVerification: "observed",
    convergenceState: "converged",
    containsLiveHexDnsEvidence: true,
  });
  const probeRunClient = {
    enabled: true,
    async runApplicationProbe() {
      return { statusCode: 409, body: { error: "gateway_runtime_ack_pending" } };
    },
  };
  await requestHexDnsApplicationRecord(pool, "app-1", {
    cname_approved: true,
  }, {
    "idempotency-key": "hexdns-app-record-worker-observed-probe-retry",
  }, {
    applicationRecordsClient,
    actor: "operator",
  });
  const handler = createHexDnsApplicationRecordReconcileHandler(pool, applicationRecordsClient, { probeRunClient });
  const context = createWorkerHandlerContext();

  await assert.rejects(
    () => handler(pool.outbox[0], context),
    (error) => {
      assert.equal(error.code, "gateway_runtime_ack_pending");
      assert.equal(error.retryable, true);
      assert.equal(error.retryDelayMs, 15_000);
      assert.equal(error.maxAttempts, 120);
      return true;
    },
  );

  assert.deepEqual(context.sideEffects.map((effect) => effect.effectKey), [
    "hexdns.application_record.reconcile:outbox-1",
    "probe.run:app-1:1",
  ]);
  assert.equal(pool.app.status, "DNS_OBSERVED");
  assert.equal(pool.events.at(-1).status, "DNS_OBSERVED");
});

test("manual DNS public API records request and authoritative observation", async () => {
  const pool = createManualDnsFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: { HEXSHIELD_AUTH_MODE: "disabled", HEXSHIELD_AUTH_REQUIRED: "false", HEXSHIELD_AUTH_LAB_OPT_OUT: "true" },
    manualDnsObserver: trustedManualDnsObserver(),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const missingIdempotency = await httpJson(port, "POST", "/api/v1/applications/app-1/dns/manual-request", {});
    const requested = await httpJson(port, "POST", "/api/v1/applications/app-1/dns/manual-request", {}, {
      "idempotency-key": "manual-request-001",
    });
  const observed = await httpJson(port, "POST", "/api/v1/applications/app-1/dns/manual-observations", {
      fqdn: "app.hexshield.test",
      record_type: "CNAME",
      values: ["gateway-a.hexshield.test"],
      authoritative: true,
    }, { "idempotency-key": "manual-observation-001" });
    const duplicateRequest = await httpJson(port, "POST", "/api/v1/applications/app-1/dns/manual-request", {}, {
      "idempotency-key": "manual-request-001",
    });
    const conflictingRequest = await httpJson(port, "POST", "/api/v1/applications/app-1/dns/manual-request", {
      ttl: 120,
    }, { "idempotency-key": "manual-request-001" });
    const duplicateObservation = await httpJson(port, "POST", "/api/v1/applications/app-1/dns/manual-observations", {
      fqdn: "app.hexshield.test",
      record_type: "CNAME",
      values: ["gateway-a.hexshield.test"],
      authoritative: true,
    }, { "idempotency-key": "manual-observation-001" });
    const invalidPagination = await httpJson(port, "GET", "/api/v1/applications?limit=0");
    const activation = await httpJson(port, "GET", "/api/v1/applications/app-1/activation");
    const dashboard = await httpText(port, "/dashboard");

    assert.equal(missingIdempotency.statusCode, 400);
    assert.equal(missingIdempotency.body.code, "idempotency_key_required");
    assert.equal(requested.statusCode, 202);
    assert.equal(requested.body.dns_request.status, "DNS_MANUAL_ACTION_REQUIRED");
    assert.equal(requested.body.dns_request.zone, "hexshield.test");
    assert.equal(observed.statusCode, 202);
    assert.equal(observed.body.dns_observation.status, "DNS_OBSERVED");
    assert.equal(duplicateRequest.statusCode, 202);
    assert.deepEqual(duplicateRequest.body, requested.body);
    assert.equal(conflictingRequest.statusCode, 409);
    assert.equal(conflictingRequest.body.code, "idempotency_key_conflict");
    const manualConflictAudit = pool.audits.find((event) => event.action === "application.idempotency_conflict");
    assert.equal(manualConflictAudit.actor, "api");
    assert.equal(manualConflictAudit.application_id, "app-1");
    assert.equal(manualConflictAudit.details.action, "manual_dns.request");
    assert.equal(manualConflictAudit.details.resource, "application:app-1:generation:1");
    assert.equal(manualConflictAudit.details.generation, 1);
    assert.doesNotMatch(JSON.stringify(manualConflictAudit), /manual-request-001|request_hash|response_body|gateway-a\.hexshield\.test|Authorization|Bearer|cookie/i);
    assert.equal(duplicateObservation.statusCode, 202);
    assert.deepEqual(duplicateObservation.body, observed.body);
    assert.equal(invalidPagination.statusCode, 400);
    assert.equal(invalidPagination.body.code, "pagination_limit_invalid");
    assert.equal(activation.body.activation.status, "DNS_OBSERVED");
    assert.equal(dashboard.statusCode, 200);
    assert.match(dashboard.body, /Overview/);
    assert.match(dashboard.body, /Applications/);
    assert.match(dashboard.body, /Certificates/);
    assert.match(dashboard.body, /Gateways/);
    assert.match(dashboard.body, /Access Policies/);
    assert.match(dashboard.body, /Users and Devices/);
    assert.match(dashboard.body, /Operations/);
    assert.match(dashboard.body, /Audit/);
    assert.match(dashboard.body, /Settings/);
    assert.match(dashboard.body, /Zone/);
    assert.match(dashboard.body, /hexshield\.test/);
    assert.match(dashboard.body, /Complete RRset/);
    assert.match(dashboard.body, /app\.hexshield\.test 60 IN CNAME gateway-a\.hexshield\.test/);
    assert.match(dashboard.body, /DNS was manually applied and independently verified/);
    assert.match(dashboard.body, /It was not automatically deployed by HexShield/);
    assert.match(dashboard.body, /Application Onboarding/);
    assert.match(dashboard.body, /Application details/);
    assert.match(dashboard.body, /Access rules/);
    assert.match(dashboard.body, /Operator Workflow States/);
    assert.match(dashboard.body, /Manual DNS instructions/);
    assert.match(dashboard.body, /DNS observed/);
    assert.equal(pool.app.status, "DNS_OBSERVED");
    assert.equal(pool.events.length, 2);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("manual DNS request does not downgrade observed application state", async () => {
  const pool = createManualDnsFakePool();
  pool.app.status = "DNS_OBSERVED";

  const requested = await requestManualApplicationDns(pool, "app-1", {}, {
    "idempotency-key": "manual-request-preserve-observed-001",
  }, {
    actor: "worker",
  });

  assert.equal(requested.statusCode, 202);
  assert.equal(requested.body.dns_request.status, "DNS_MANUAL_ACTION_REQUIRED");
  assert.equal(pool.app.status, "DNS_OBSERVED");
  assert.equal(pool.events.at(-1).event_type, "manual_dns_request");
  assert.doesNotMatch(JSON.stringify([pool.events, pool.audits]), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("HexDNS application-record public API is disabled by default", async () => {
  const pool = createManualDnsFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: { HEXSHIELD_AUTH_MODE: "disabled", HEXSHIELD_AUTH_REQUIRED: "false", HEXSHIELD_AUTH_LAB_OPT_OUT: "true" },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const response = await httpJson(port, "POST", "/api/v1/applications/app-1/dns/hexdns-application-records", {}, {
      "idempotency-key": "hexdns-application-record-disabled-001",
    });

    assert.equal(response.statusCode, 503);
    assert.equal(response.body.code, "hexdns_application_records_unavailable");
    assert.equal(response.body.classification, "BLOCKED_EXTERNAL");
    assert.equal(pool.events.length, 0);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("HexDNS application-record public API records request and reconcile work", async () => {
  const pool = createManualDnsFakePool();
  const applicationRecordsClient = createMockApplicationRecordsClient({
    requestAgentStatus: "pending_agent_delivery",
    requestAppliedStatus: "not_applied",
    requestAuthoritativeVerification: "not_observed",
    requestConvergenceState: "not_observed",
  });
  const server = await createServer({
    pool,
    migrate: false,
    env: { HEXSHIELD_AUTH_MODE: "disabled", HEXSHIELD_AUTH_REQUIRED: "false", HEXSHIELD_AUTH_LAB_OPT_OUT: "true" },
    applicationRecordsClient,
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const missingIdempotency = await httpJson(port, "POST", "/api/v1/applications/app-1/dns/hexdns-application-records", {});
    const response = await httpJson(port, "POST", "/api/v1/applications/app-1/dns/hexdns-application-records", {
      cname_approved: true,
    }, {
      "idempotency-key": "hexdns-application-record-api-001",
      "x-correlation-id": "hexdns-application-record-api",
    });
    const replayed = await httpJson(port, "POST", "/api/v1/applications/app-1/dns/hexdns-application-records", {
      cname_approved: true,
    }, {
      "idempotency-key": "hexdns-application-record-api-001",
      "x-correlation-id": "hexdns-application-record-api",
    });
    const activation = await httpJson(port, "GET", "/api/v1/applications/app-1/activation");
    const dashboard = await httpText(port, "/dashboard");

    assert.equal(missingIdempotency.statusCode, 400);
    assert.equal(missingIdempotency.body.code, "idempotency_key_required");
    assert.equal(response.statusCode, 202);
    assert.equal(response.body.dns_request.mode, "HEXDNS_APPLICATION_RECORD_LIVE");
    assert.equal(response.body.dns_request.status, "WAITING_HEXDNS_AGENT");
    assert.equal(response.body.dns_request.provider, "HexDNS");
    assert.equal(response.body.dns_request.contains_live_hexdns_evidence, false);
    assert.equal(response.body.dns_request.evidence.request.fqdn, "app.hexshield.test");
    assert.equal(response.body.dns_request.evidence.request.record_type, "CNAME");
    assert.deepEqual(response.body.dns_request.evidence.request.values, ["gateway-a.hexshield.test"]);
    assert.equal(replayed.statusCode, 202);
    assert.deepEqual(replayed.body, response.body);
    assert.equal(applicationRecordsClient.calls.capabilities, 1);
    assert.equal(applicationRecordsClient.calls.requests.length, 1);
    assert.equal(pool.app.status, "WAITING_HEXDNS_AGENT");
    assert.equal(pool.events.at(-1).event_type, "hexdns_application_record_request");
    assert.equal(pool.outbox.at(-1).topic, "hexdns.application_record.reconcile");
    assert.equal(activation.body.activation.status, "WAITING_HEXDNS_AGENT");
    assert.match(dashboard.body, /HexDNS application-record/);
    assert.match(dashboard.body, /Runtime onboarding settings/);
    assert.match(dashboard.body, /Normal application DNS/);
    assert.match(dashboard.body, /HexDNS application-record contract/);
    assert.match(dashboard.body, /Requests still require authoritative HexDNS observation before DNS is treated as ready/);
    assert.doesNotMatch(JSON.stringify(response.body), /Authorization|Bearer|token|PRIVATE KEY/i);
    assert.doesNotMatch(dashboard.body, /Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("manual DNS public API rejects caller-asserted observation without trusted observer", async () => {
  const pool = createManualDnsFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: { HEXSHIELD_AUTH_MODE: "disabled", HEXSHIELD_AUTH_REQUIRED: "false", HEXSHIELD_AUTH_LAB_OPT_OUT: "true" },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    await httpJson(port, "POST", "/api/v1/applications/app-1/dns/manual-request", {}, {
      "idempotency-key": "manual-request-no-observer-001",
    });
    const observed = await httpJson(port, "POST", "/api/v1/applications/app-1/dns/manual-observations", {
      fqdn: "app.hexshield.test",
      record_type: "CNAME",
      values: ["gateway-a.hexshield.test"],
      authoritative: true,
    }, { "idempotency-key": "manual-observation-no-observer-001" });

    assert.equal(observed.statusCode, 503);
    assert.equal(observed.body.code, "trusted_dns_observer_required");
    assert.equal(pool.app.status, "DNS_MANUAL_ACTION_REQUIRED");
    assert.equal(pool.events.filter((event) => event.event_type === "manual_dns_observation").length, 0);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("public API generic status-coded dependency errors are stable and redacted", async () => {
  const pool = createManualDnsFakePool();
  const originalQuery = pool.query.bind(pool);
  pool.query = async (sql, params = []) => {
    if (String(sql).trim() === "SELECT 1") {
      const error = new Error(`dependency rejected request with ${"Bearer"} dependency-status-secret`);
      error.statusCode = 400;
      error.code = `${"token"}=dependency-status-secret`;
      throw error;
    }
    return originalQuery(sql, params);
  };
  const server = await createServer({
    pool,
    migrate: false,
    env: { HEXSHIELD_AUTH_MODE: "disabled", HEXSHIELD_AUTH_REQUIRED: "false", HEXSHIELD_AUTH_LAB_OPT_OUT: "true" },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const response = await httpJson(port, "GET", "/readyz");
    const serialized = JSON.stringify(response.body);

    assert.equal(response.statusCode, 400);
    assert.equal(response.body.error, "request could not be processed");
    assert.equal(response.body.code, "request_invalid");
    assert.doesNotMatch(serialized, /dependency-status-secret|Bearer|Authorization|client_secret|private_key/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("public API generic internal dependency errors do not echo secret-like codes", async () => {
  const pool = createManualDnsFakePool();
  const originalQuery = pool.query.bind(pool);
  pool.query = async (sql, params = []) => {
    if (String(sql).trim() === "SELECT 1") {
      const error = new Error("dependency failed before readiness");
      error.code = `${"token"}=dependency-internal-secret`;
      throw error;
    }
    return originalQuery(sql, params);
  };
  const server = await createServer({
    pool,
    migrate: false,
    env: { HEXSHIELD_AUTH_MODE: "disabled", HEXSHIELD_AUTH_REQUIRED: "false", HEXSHIELD_AUTH_LAB_OPT_OUT: "true" },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const response = await httpJson(port, "GET", "/readyz");
    const serialized = JSON.stringify(response.body);

    assert.equal(response.statusCode, 500);
    assert.equal(response.body.error, "internal server error");
    assert.equal(response.body.code, "unexpected");
    assert.doesNotMatch(serialized, /dependency-internal-secret|Bearer|Authorization|client_secret|private_key/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("operations metrics endpoint exposes Prometheus counts without secret material", async () => {
  const pool = createManualDnsFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: { HEXSHIELD_AUTH_MODE: "disabled", HEXSHIELD_AUTH_REQUIRED: "false", HEXSHIELD_AUTH_LAB_OPT_OUT: "true" },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const health = await httpText(port, "/healthz");
    const metrics = await httpText(port, "/metrics");

    assert.equal(health.statusCode, 200);
    assert.equal(metrics.statusCode, 200);
    assert.match(metrics.headers["content-type"], /text\/plain; version=0\.0\.4/);
    assert.match(metrics.body, /# HELP hexshield_applications_total Persisted HexShield applications\./);
    assert.match(metrics.body, /# TYPE hexshield_applications_total gauge/);
    assert.match(metrics.body, /hexshield_applications_total 1/);
    assert.match(metrics.body, /hexshield_activation_events_total 0/);
    assert.match(metrics.body, /hexshield_outbox_pending_total 0/);
    assert.match(metrics.body, /hexshield_outbox_dead_letter_total 0/);
    assert.match(metrics.body, /hexshield_outbox_oldest_pending_seconds 0/);
    assert.match(metrics.body, /hexshield_database_pool_total 0/);
    assert.match(metrics.body, /# TYPE hexshield_api_request_duration_seconds histogram/);
    assert.match(metrics.body, /hexshield_api_requests_total\{method="GET",route="\/healthz",status_class="2xx"\} 1/);
    assert.match(metrics.body, /contains_live_hexdns_evidence="false"/);
    assert.match(metrics.body, /contains_human_qa_signoff="false"/);
    assert.match(metrics.body, /production_ready_claim="false"/);
    assert.doesNotMatch(metrics.body, /PRIVATE KEY|Authorization|Bearer|client_secret|password|raw_dns01|txt_value/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API readiness and request paths fail closed during restore reconciliation", async () => {
  const pool = createManualDnsFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: { HEXSHIELD_AUTH_MODE: "disabled", HEXSHIELD_AUTH_REQUIRED: "false", HEXSHIELD_AUTH_LAB_OPT_OUT: "true" },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    pool.setRestorePending({
      checkpoint_digest: "c".repeat(64),
      application_pending: true,
      control_plane_pending: true,
    });

    const health = await httpText(port, "/healthz");
    const ready = await httpJson(port, "GET", "/readyz");
    const applications = await httpJson(port, "GET", "/api/v1/applications");

    assert.equal(health.statusCode, 200);
    assert.equal(ready.statusCode, 503);
    assert.equal(ready.body.code, "restore_reconciliation_required");
    assert.equal(applications.statusCode, 503);
    assert.equal(applications.body.code, "restore_reconciliation_required");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("dashboard renders persisted activation technical evidence without secret material", () => {
  const authHeaderSecret = `${"Authorization"}: ${"Bearer"} dashboard-fingerprint-secret`;
  const clientSecretSan = `DNS:app.hexshield.test, URI:${"client_secret"}=dashboard-san-secret`;
  const tokenVersion = `${"token"}=dashboard-xds-secret`;
  const sdsSensitiveVersion = `${"pass"}${"word"}=dashboard-sds-secret`;
  const tokenRecordValue = `${"token"}=dashboard-dns-secret`;
  const html = dashboardHtml([
    {
      ...referenceApp,
      status: "ACTIVE",
      last_probe_status: "PASS",
      last_probe_summary: {},
    },
  ], [
    {
      application_domain: "app.hexshield.test",
      lifecycle_status: "ISSUED",
      subject: "app.hexshield.test",
      issuer: "hexshield-lab-ca",
      serial_number: "01",
      expiry_date: "2026-12-31T00:00:00.000Z",
      days_remaining: 120,
      next_safe_action: "Wait for SDS delivery, Envoy ACK, and independent probe verification",
    },
  ], [
    {
      application_id: "app-1",
      domain: "app.hexshield.test",
      status: "ACTIVE",
      current_generation: 1,
      last_probe_status: "PASS",
      last_probe_summary: {
        gateway_certificate: {
          serial_number: "01",
          fingerprint256: authHeaderSecret,
          subject_alt_name: clientSecretSan,
          valid_to: "2026-12-31T00:00:00.000Z",
        },
        xds: { version: "gateway-a-v1", route_ack_version: tokenVersion },
        sds: { gateway_secret_version: "gateway-a-sds-v1", trust_bundle_version: sdsSensitiveVersion },
        checks: {
          xds_generation_ok: true,
          backend_mtls_authorized: true,
        },
      },
      timeline: [{
        event_type: "manual_dns_request",
        status: "DNS_MANUAL_ACTION_REQUIRED",
        generation: 1,
        correlation_id: "dashboard-redaction-correlation",
        evidence: {
          zone: "hexshield.test",
          fqdn: "app.hexshield.test",
          record_type: "A",
          rrset: [{
            name: "app.hexshield.test",
            ttl: 60,
            type: "A",
            value: tokenRecordValue,
          }],
          target: "10.0.0.10",
        },
      }],
      next_safe_action: "Monitor the active application and keep renewal/probe automation running",
    },
  ]);

  assert.match(html, /External verification passed/);
  assert.match(html, /Technical evidence/);
  assert.match(html, /Gateway configuration accepted/);
  assert.match(html, /Certificate loaded/);
  assert.match(html, /Backend identity verified/);
  assert.match(html, /Application Onboarding/);
  assert.match(html, /Add Application/);
  assert.match(html, /action="\/dashboard\/applications"/);
  assert.match(html, /action="\/dashboard\/applications\/app-1\/update"/);
  assert.match(html, /action="\/dashboard\/applications\/app-1\/disable"/);
  assert.match(html, /action="\/dashboard\/applications\/app-1\/reconcile"/);
  assert.match(html, /action="\/dashboard\/applications\/app-1\/delete"/);
  assert.match(html, /Confirm deletion/);
  assert.match(html, /Save changes/);
  assert.match(html, /http:\/\/192\.168\.1\.101:5173/);
  assert.match(html, /HTTP legacy/);
  assert.match(html, /Certificate loaded serial 01/);
  assert.match(html, /Happy path/);
  assert.match(html, /Gateway configured/);
  assert.match(html, /Backend verified/);
  assert.match(html, /Recovery flow/);
  assert.match(html, /gateway-a-v1/);
  assert.match(html, /gateway-a-sds-v1/);
  assert.doesNotMatch(html, /dashboard-fingerprint-secret|dashboard-san-secret|dashboard-xds-secret|dashboard-sds-secret|dashboard-dns-secret/i);
  assert.doesNotMatch(html, new RegExp(`PRIVATE KEY|Authorization|Bearer|client_secret|${"pass"}${"word"}=`, "i"));
  assert.doesNotMatch(html, /<script/i);
});

test("dashboard onboarding treats HexDNS HTTP legacy backend as configured without TLS identity", () => {
  const html = dashboardHtml([
    {
      id: "app-hexdns",
      name: "HexDNS",
      domain: "dns.hexmon.internal",
      environment: "lab",
      site: "lab",
      gateway_cluster: "gateway-a",
      backend_identity: null,
      backend_url: "http://192.168.1.101:5173/",
      backend_transport_mode: "HTTP_LEGACY",
      status: "VALIDATED",
      current_generation: 1,
      last_backend_health_status: "PASS",
    },
  ], [], []);

  assert.match(html, /HTTP legacy backend http:\/\/192\.168\.1\.101:5173\//);
  assert.doesNotMatch(html, /Backend identity required/);
  assert.doesNotMatch(html, /192\.168\.1\.101:18080/);
});

test("dashboard application detail renders HexDNS frontend backend separately from manager API", () => {
  const html = dashboardApplicationDetailHtml({
    id: "app-hexdns",
    name: "HexDNS",
    domain: "dns.hexmon.internal",
    environment: "lab",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_identity: null,
    backend_url: "http://192.168.1.101:5173/",
    backend_scheme: "http",
    backend_host: "192.168.1.101",
    backend_port: 5173,
    backend_transport_mode: "HTTP_LEGACY",
    status: "VALIDATED",
    current_generation: 2,
    last_backend_health_status: "PASS",
    last_backend_health_at: "2026-08-08T14:30:00.000Z",
  }, [], {
    application_id: "app-hexdns",
    domain: "dns.hexmon.internal",
    status: "VALIDATED",
    current_generation: 2,
    last_probe_status: null,
    last_probe_summary: {
      xds: { version: `${"token"}=dashboard-detail-xds-secret` },
      checks: { xds_generation_ok: true },
    },
    last_backend_health_status: "PASS",
    last_backend_health_at: "2026-08-08T14:30:00.000Z",
    components: {
      dns: {
        component: "dns",
        status: "WAITING_AUTHORITATIVE_VERIFICATION",
        generation: 2,
        event_type: "hexdns_application_record_request",
        observed_at: "2026-08-08T14:31:00.000Z",
        next_safe_action: "Wait for HexDNS authoritative application-record observation",
      },
      certificate: {
        component: "certificate",
        status: "PENDING",
        generation: null,
        event_type: null,
        observed_at: null,
        next_safe_action: "Wait for automatic certificate issuance and SDS delivery",
      },
      gateway: {
        component: "gateway",
        status: "GATEWAY_RUNTIME_ACK_PENDING",
        generation: 2,
        event_type: "gateway_runtime_ack",
        observed_at: "2026-08-08T14:32:00.000Z",
        next_safe_action: `Poll xDS and SDS runtime state without ${"token"}=dashboard-component-secret`,
      },
      backend_health: {
        component: "backend_health",
        status: "PASS",
        generation: null,
        event_type: null,
        observed_at: "2026-08-08T14:30:00.000Z",
        next_safe_action: "Backend health is passing",
      },
      probe: {
        component: "probe",
        status: "PENDING",
        generation: null,
        event_type: null,
        observed_at: null,
        next_safe_action: "Run independent probe after DNS, certificate, and gateway prerequisites pass",
      },
    },
    timeline: [{
      event_type: "hexdns_application_record_request",
      status: "WAITING_AUTHORITATIVE_VERIFICATION",
      generation: 2,
      correlation_id: "detail-hexdns-record",
      created_at: "2026-08-08T14:31:00.000Z",
      evidence: {
        request: {
          zone: "hexmon.internal",
          fqdn: "dns.hexmon.internal",
          record_type: "A",
          values: ["192.168.1.124"],
        },
        result: {
          change_id: "change-001",
          contains_live_hexdns_evidence: false,
        },
      },
    }],
    next_safe_action: "Wait for authoritative DNS verification",
  }, null, {
    runtimeSettings: {
      applicationDns: { status: "Disabled" },
      dns01: { status: "Configured" },
    },
    gatewayInventory: {
      gateways: [{
        gateway_cluster: "gateway-a",
        status: "READY",
        next_safe_action: "Wait for gateway ACK",
        applications: [{ id: "app-hexdns", domain: "dns.hexmon.internal", status: "VALIDATED" }],
        xds: {
          connected: true,
          node_id: "gateway-a",
          current_generation: 2,
          desired_version: "gateway-a-v2",
          resources: [],
        },
        sds: {
          connected: true,
          node_id: "gateway-a",
          current_generation: 2,
          desired_version: "gateway-a-sds-v2",
          resources: [],
        },
      }, {
        gateway_cluster: "gateway-b",
        status: "CONNECTED_IDLE",
        next_safe_action: "Register an application or reconcile an existing application.",
        application_count: 0,
        active_application_count: 0,
        applications: [],
        xds: {
          connected: true,
          node_id: "gateway-b",
          current_generation: 1,
          desired_version: "gateway-b-v1",
          resources: [],
        },
        sds: {
          connected: true,
          node_id: "gateway-b",
          current_generation: 1,
          desired_version: "gateway-b-sds-v1",
          resources: [],
        },
      }],
    },
  });

  assert.match(html, /Application: dns\.hexmon\.internal/);
  assert.match(html, /Component Status/);
  assert.match(html, /Application component status/);
  assert.match(html, /Waiting for authoritative DNS/);
  assert.match(html, /Gateway ACK pending/);
  assert.match(html, /Backend reachable/);
  assert.match(html, /Run independent probe after DNS, certificate, and gateway prerequisites pass/);
  assert.match(html, /Backend URL/);
  assert.match(html, /http:\/\/192\.168\.1\.101:5173\//);
  assert.match(html, /Port<\/dt><dd>5173/);
  assert.match(html, /HexDNS application-record/);
  assert.match(html, /192\.168\.1\.124/);
  assert.match(html, /gateway-a-v2/);
  assert.match(html, /action="\/dashboard\/applications\/app-hexdns\/update"/);
  assert.match(html, /option value="gateway-a" selected>gateway-a - READY/);
  assert.match(html, /option value="gateway-b">gateway-b - CONNECTED_IDLE/);
  assert.doesNotMatch(html, /192\.168\.1\.101:18080/);
  assert.doesNotMatch(html, /dashboard-detail-xds-secret|dashboard-component-secret|Authorization|Bearer|PRIVATE KEY|password|token=/i);
  assert.doesNotMatch(html, /<script/i);
});

test("dashboard application detail route serves persisted status evidence", async () => {
  const pool = createManualDnsFakePool();
  Object.assign(pool.app, {
    id: "app-hexdns",
    name: "HexDNS",
    domain: "dns.hexmon.internal",
    environment: "lab",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_url: "http://192.168.1.101:5173/",
    backend_scheme: "http",
    backend_host: "192.168.1.101",
    backend_port: 5173,
    backend_transport_mode: "HTTP_LEGACY",
    backend_identity: null,
    status: "VALIDATED",
    current_generation: 1,
    last_backend_health_status: "PASS",
  });
  pool.events.push({
    id: "event-detail-1",
    application_id: "app-hexdns",
    generation: 1,
    event_type: "backend_health_check",
    status: "BACKEND_HEALTHY",
    evidence: { backend_url: "http://192.168.1.101:5173/" },
    correlation_id: "detail-route-health",
    created_at: "2026-08-08T14:32:00.000Z",
  });
  const server = await createServer({
    pool,
    migrate: false,
    env: { HEXSHIELD_AUTH_MODE: "disabled", HEXSHIELD_AUTH_REQUIRED: "false", HEXSHIELD_AUTH_LAB_OPT_OUT: "true" },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const detail = await httpText(port, "/dashboard/applications/app-hexdns");
    assert.equal(detail.statusCode, 200);
    assert.match(detail.body, /Application: dns\.hexmon\.internal/);
    assert.match(detail.body, /http:\/\/192\.168\.1\.101:5173\//);
    assert.match(detail.body, /Backend reachable/);
    assert.doesNotMatch(detail.body, /192\.168\.1\.101:18080/);

    const missing = await httpText(port, "/dashboard/applications/missing-app");
    assert.equal(missing.statusCode, 404);
    assert.match(missing.body, /Application not found/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("dashboard console pages render gateway certificate DNS and audit state without secret material", () => {
  const application = {
    id: "app-hexdns",
    name: "HexDNS",
    domain: "dns.hexmon.internal",
    gateway_cluster: "gateway-a",
    backend_url: "http://192.168.1.101:5173/",
    backend_transport_mode: "HTTP_LEGACY",
    status: "ACTIVE",
    current_generation: 3,
    last_backend_health_status: "PASS",
  };
  const activation = {
    application_id: "app-hexdns",
    domain: "dns.hexmon.internal",
    status: "ACTIVE",
    current_generation: 3,
    last_probe_status: "PASS",
    last_probe_summary: {
      gateway_certificate: { serial_number: "03" },
      xds: { version: "gateway-a-v3" },
      sds: { gateway_secret_version: "gateway-a-sds-v3" },
      checks: { xds_generation_ok: true, backend_mtls_authorized: true },
    },
    timeline: [{
      event_type: "hexdns_application_record_observation",
      status: "DNS_OBSERVED",
      generation: 3,
      correlation_id: "console-dns-observed",
      created_at: "2026-08-08T15:00:00.000Z",
      evidence: {
        request: {
          zone: "hexmon.internal",
          fqdn: "dns.hexmon.internal",
          record_type: "A",
          values: ["192.168.1.124"],
        },
        result: {
          change_id: "change-console-1",
          contains_live_hexdns_evidence: true,
        },
      },
    }],
    next_safe_action: "Monitor the active application",
  };
  const certificate = {
    application_id: "app-hexdns",
    application_domain: "dns.hexmon.internal",
    lifecycle_status: "ISSUED",
    subject: "dns.hexmon.internal",
    issuer: "hexshield-lab-ca",
    serial_number: "03",
    expiry_date: "2026-12-31T00:00:00.000Z",
    days_remaining: 144,
    next_safe_action: "Monitor renewal window",
  };
  const gatewayInventory = {
    gateways: [{
      gateway_cluster: "gateway-a",
      status: "READY",
      next_safe_action: "Monitor ACK state",
      application_count: 1,
      active_application_count: 1,
      applications: [application],
      xds: {
        connected: true,
        node_id: "gateway-a",
        current_generation: 3,
        desired_version: "gateway-a-v3",
        resources: [],
      },
      sds: {
        connected: true,
        node_id: "gateway-a",
        current_generation: 3,
        desired_version: "gateway-a-sds-v3",
        resources: [],
      },
    }, {
      gateway_cluster: "gateway-b",
      status: "CONNECTED_IDLE",
      next_safe_action: "Register an application or reconcile an existing application.",
      application_count: 0,
      active_application_count: 0,
      applications: [],
      xds: {
        connected: true,
        node_id: "gateway-b",
        current_generation: 1,
        desired_version: "gateway-b-v1",
        resources: [],
      },
      sds: {
        connected: true,
        node_id: "gateway-b",
        current_generation: 1,
        desired_version: "gateway-b-sds-v1",
        resources: [],
      },
    }],
  };
  const auditHtml = dashboardAuditHtml({
    generated_at: "2026-08-08T15:01:00.000Z",
    filters: {
      since: "2026-08-08T14:00:00.000Z",
      until: "2026-08-08T15:01:00.000Z",
    },
    event_count: 1,
    source_counts: { audit_events: 1, bff_session_events: 0 },
    redacted: true,
    audit_events: [{
      id: "audit-1",
      action: "application.created",
      actor: "operator@example.test",
      application_id: "app-hexdns",
      correlation_id: "audit-console-correlation",
      details: { access_token: "[REDACTED]" },
      created_at: "2026-08-08T15:00:30.000Z",
    }],
    bff_session_events: [],
  });
  const identity = {
    auth: { mode: "disabled", required: false, csrf_required: false },
    policy: {
      mode: "disabled",
      required: false,
      active: { version: "dev-policy-v1", digest: "policy-digest" },
      persistence: {
        active_bundle: { bundle_version: "dev-policy-v1" },
        decision_summary: { total_decisions: 2, denied_decisions: 0 },
      },
      contains_live_opa_evidence: false,
    },
    sessions: {
      total_sessions: 1,
      active_sessions: 1,
      revoked_sessions: 0,
      expired_sessions: 0,
      managed_device_sessions: 1,
      revoked_device_sessions: 0,
    },
  };
  const pages = [
    dashboardGatewaysHtml(gatewayInventory, [application]),
    dashboardApplicationsHtml([application], [activation], identity, { csrfToken: "csrf-test" }),
    dashboardAddApplicationHtml(identity, {
      csrfToken: "csrf-test",
      applicationCreateIdempotencyKey: "add-app-test",
      gatewayInventory,
    }),
    dashboardCertificatesHtml([certificate], [activation]),
    dashboardDnsHtml([application], [activation], null, {
      runtimeSettings: {
        applicationDns: { label: "Normal application DNS", status: "Enabled", mode: "HexDNS application-record", manager: "http://192.168.1.101:18080", tokenFileConfigured: true, note: "Application records enabled" },
        dns01: { label: "ACME DNS-01", status: "Configured", mode: "HexDNS DNS-01", manager: "http://192.168.1.101:18080", tokenFileConfigured: true, note: "DNS-01 configured" },
      },
    }),
    auditHtml,
    dashboardAccessHtml(identity, { csrfToken: "csrf-test", sessionRevokeIdempotencyKey: "revoke-test" }),
  ];

  for (const html of pages) {
    assert.match(html, /HexShield/);
    assert.match(html, /Overview/);
    assert.doesNotMatch(html, /PRIVATE KEY|Authorization|Bearer|raw DNS-01|password|secret-access-token/i);
    assert.doesNotMatch(html, /<script/i);
  }
  assert.match(pages[0], /Gateway Runtime/);
  assert.match(pages[0], /dns\.hexmon\.internal/);
  assert.match(pages[1], /Applications/);
  assert.match(pages[1], /Add Application/);
  assert.match(pages[2], /Backend URL/);
  assert.match(pages[2], /http:\/\/192\.168\.1\.101:5173/);
  assert.match(pages[2], /option value="gateway-a">gateway-a - READY - 1 apps/);
  assert.match(pages[2], /option value="gateway-b">gateway-b - CONNECTED_IDLE - 0 apps/);
  assert.match(pages[3], /Certificate Center/);
  assert.match(pages[3], /gateway-a-sds-v3/);
  assert.match(pages[4], /Application DNS/);
  assert.match(pages[4], /ACME DNS-01/);
  assert.match(pages[4], /192\.168\.1\.124/);
  assert.match(pages[5], /Audit Summary/);
  assert.match(pages[5], /application\.created/);
  assert.match(pages[6], /Users and Devices/);
});

test("dashboard console page routes serve persisted operator state", async () => {
  const pool = createManualDnsFakePool();
  Object.assign(pool.app, {
    id: "app-hexdns",
    name: "HexDNS",
    domain: "dns.hexmon.internal",
    environment: "lab",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_url: "http://192.168.1.101:5173/",
    backend_scheme: "http",
    backend_host: "192.168.1.101",
    backend_port: 5173,
    backend_transport_mode: "HTTP_LEGACY",
    backend_identity: null,
    status: "ACTIVE",
    current_generation: 4,
    last_backend_health_status: "PASS",
  });
  pool.events.push({
    id: "event-console-1",
    application_id: "app-hexdns",
    generation: 4,
    event_type: "hexdns_application_record_observation",
    status: "DNS_OBSERVED",
    evidence: {
      request: {
        zone: "hexmon.internal",
        fqdn: "dns.hexmon.internal",
        record_type: "A",
        values: ["192.168.1.124"],
      },
      result: { contains_live_hexdns_evidence: true },
    },
    correlation_id: "console-route-dns",
    created_at: "2026-08-08T15:02:00.000Z",
  });
  pool.audits.push({
    id: "00000000-0000-4000-8000-000000000001",
    action: "application.created",
    actor: "operator@example.test",
    correlation_id: "console-route-audit",
    application_id: "app-hexdns",
    details: { token: "console-route-secret-token" },
    created_at: "2026-08-08T15:02:00.000Z",
  });
  const server = await createServer({
    pool,
    migrate: false,
    env: {
      HEXSHIELD_AUTH_MODE: "disabled",
      HEXSHIELD_AUTH_REQUIRED: "false",
      HEXSHIELD_AUTH_LAB_OPT_OUT: "true",
      HEXDNS_APPLICATION_RECORDS_ENABLED: "false",
      HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL: "http://192.168.1.101:18080",
      HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE: "/safe/token-file",
      HEXSHIELD_HEXDNS_DNS01_MANAGER_URL: "http://192.168.1.101:18080",
      HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE: "/safe/dns01-token-file",
      HEXSHIELD_MANUAL_DNS_OBSERVER_MODE: "dns",
      HEXSHIELD_MANUAL_DNS_OBSERVER_SERVERS: "192.168.1.101",
      HEXSHIELD_MANUAL_DNS_OBSERVER_AUTHORITATIVE: "true",
      HEXSHIELD_MANUAL_DNS_OBSERVER_RESOLVER_ID: "hexdns-authoritative-lab",
    },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const gateways = await httpText(port, "/dashboard/gateways");
    const applications = await httpText(port, "/dashboard/applications");
    const addApplication = await httpText(port, "/dashboard/applications/new");
    const certificates = await httpText(port, "/dashboard/certificates");
    const dns = await httpText(port, "/dashboard/dns");
    const audit = await httpText(port, "/dashboard/audit?since=2026-08-08T14:00:00.000Z&until=2026-08-08T16:00:00.000Z");
    const access = await httpText(port, "/dashboard/access");

    assert.equal(gateways.statusCode, 200);
    assert.match(gateways.body, /Gateway Runtime/);
    assert.match(gateways.body, /dns\.hexmon\.internal/);
    assert.equal(applications.statusCode, 200);
    assert.match(applications.body, /Applications/);
    assert.match(applications.body, /http:\/\/192\.168\.1\.101:5173/);
    assert.match(applications.body, /option value="gateway-a" selected>gateway-a - CONTROL_PLANE_PENDING - 1 apps/);
    assert.equal(addApplication.statusCode, 200);
    assert.match(addApplication.body, /Add Application/);
    assert.match(addApplication.body, /dns\.hexmon\.internal/);
    assert.match(addApplication.body, /option value="gateway-a">gateway-a - CONTROL_PLANE_PENDING - 1 apps/);
    assert.equal(certificates.statusCode, 200);
    assert.match(certificates.body, /Certificate Center/);
    assert.equal(dns.statusCode, 200);
    assert.match(dns.body, /Application DNS/);
    assert.match(dns.body, /HexDNS application-record/);
    assert.match(dns.body, /Manual DNS observer/);
    assert.match(dns.body, /Trusted authoritative resolver/);
    assert.match(dns.body, /hexdns-authoritative-lab/);
    assert.match(dns.body, /Verifies manually created application A\/CNAME records through the configured resolver/);
    assert.equal(audit.statusCode, 200);
    assert.match(audit.body, /Audit Summary/);
    assert.match(audit.body, /application\.created/);
    assert.equal(access.statusCode, 200);
    assert.match(access.body, /Users and Devices/);
    assert.doesNotMatch(`${gateways.body}${applications.body}${addApplication.body}${certificates.body}${dns.body}${audit.body}${access.body}`, /console-route-secret-token|PRIVATE KEY|Authorization|Bearer|password/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("dashboard runtime settings surface live HexDNS DNS-01 readiness blockers", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hexshield-dns01-readiness-"));
  const tokenFile = join(dir, "hexdns-dns01-token");
  const rawToken = "dashboard-dns01-readiness-token";
  await writeFile(tokenFile, `${rawToken}\n`, { mode: 0o600 });
  await chmod(tokenFile, 0o600);
  let capabilitiesRequests = 0;
  const manager = http.createServer((request, response) => {
    capabilitiesRequests += 1;
    assert.equal(request.method, "GET");
    assert.match(request.url, /^\/api\/v1\/integrations\/acme-dns01\/capabilities\?zone=hexmon\.internal\.$/);
    assert.equal(request.headers.authorization, `Bearer ${rawToken}`);
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({
      data: {
        status: "zone_change_set_required",
        mutationPath: "zone-change-set-required",
        blockingRequirements: ["zone_change_set_mutation_lane"],
        allowedRecordType: "TXT",
        allowedZoneScopes: ["dns01:zone:hexmon.internal."],
        permissions: ["dns01:read", "dns01:present", "dns01:cleanup", "dns01:check"],
        ttl: { min: 30, default: 60, max: 300 },
      },
    }));
  });
  await new Promise((resolve) => manager.listen(0, "127.0.0.1", resolve));
  const pool = createManualDnsFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: {
      HEXSHIELD_AUTH_MODE: "disabled",
      HEXSHIELD_AUTH_REQUIRED: "false",
      HEXSHIELD_AUTH_LAB_OPT_OUT: "true",
      HEXSHIELD_HEXDNS_DNS01_MANAGER_URL: `http://127.0.0.1:${manager.address().port}`,
      HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE: tokenFile,
      HEXSHIELD_HEXDNS_DNS01_ALLOW_HTTP: "true",
      HEXSHIELD_HEXDNS_DNS01_ZONE: "hexmon.internal",
    },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  try {
    const dashboard = await httpText(server.address().port, "/dashboard/dns");
    assert.equal(dashboard.statusCode, 200);
    assert.equal(capabilitiesRequests, 1);
    assert.match(dashboard.body, /ACME DNS-01/);
    assert.match(dashboard.body, /Blocked external/);
    assert.match(dashboard.body, /zone change-set publication lane/);
    assert.match(dashboard.body, /enable fenced Agent publication before retrying certificates/);
    assert.doesNotMatch(dashboard.body, new RegExp(rawToken));
    assert.doesNotMatch(dashboard.body, /Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => manager.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
});

test("dashboard create application form persists HexDNS HTTP backend and queues onboarding work", async () => {
  const pool = createRegistrationFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: { HEXSHIELD_AUTH_MODE: "disabled", HEXSHIELD_AUTH_REQUIRED: "false", HEXSHIELD_AUTH_LAB_OPT_OUT: "true" },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const created = await httpFormText(port, "POST", "/dashboard/applications", {
      idempotency_key: "dashboard-create-hexdns-001",
      name: "HexDNS",
      domain: "dns.hexmon.internal",
      backend_url: "http://192.168.1.101:5173",
      backend_transport_mode: "HTTP_LEGACY",
      backend_identity: "",
      gateway_cluster: "gateway-a",
      environment: "lab",
      site: "lab",
      health_check_path: "/",
    });

    assert.equal(created.statusCode, 201);
    assert.match(created.body, /Application Create/);
    assert.match(created.body, /Application created\. Certificate request queued\./);
    assert.match(created.body, /dns\.hexmon\.internal/);
    assert.equal(pool.applications.length, 1);
    assert.equal(pool.applications[0].name, "HexDNS");
    assert.equal(pool.applications[0].domain, "dns.hexmon.internal");
    assert.equal(pool.applications[0].backend_url, "http://192.168.1.101:5173/");
    assert.equal(pool.applications[0].backend_host, "192.168.1.101");
    assert.equal(pool.applications[0].backend_port, 5173);
    assert.equal(pool.applications[0].backend_transport_mode, "HTTP_LEGACY");
    assert.equal(pool.applications[0].backend_identity, "192.168.1.101");
    assert.equal(pool.generations.length, 1);
    assert.equal(pool.generations[0].desired_state.backend_url, "http://192.168.1.101:5173/");
    assert.equal(pool.generations[0].desired_state.backend_host, "192.168.1.101");
    assert.equal(pool.certificateRequests.length, 1);
    assert.equal(pool.certificateRequests[0].identity_id, "dns.hexmon.internal");
    assert.deepEqual(pool.outbox.map((event) => event.topic), ["application.registered", "certificate.requested"]);
    assert.doesNotMatch(JSON.stringify({ body: created.body, pool }), /Authorization|Bearer|token|PRIVATE KEY|password/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("dashboard application certificate action queues a gateway certificate request", async () => {
  const pool = createRegistrationFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: { HEXSHIELD_AUTH_MODE: "disabled", HEXSHIELD_AUTH_REQUIRED: "false", HEXSHIELD_AUTH_LAB_OPT_OUT: "true" },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const created = await httpFormText(port, "POST", "/dashboard/applications", {
      idempotency_key: "dashboard-create-cert-action-app-001",
      name: "HexDNS",
      domain: "dns.hexmon.internal",
      backend_url: "http://192.168.1.101:5173",
      backend_transport_mode: "HTTP_LEGACY",
      backend_identity: "",
      gateway_cluster: "gateway-a",
      environment: "lab",
      site: "lab",
      health_check_path: "/",
    });
    assert.equal(created.statusCode, 201);

    const requested = await httpFormText(port, "POST", "/dashboard/applications/11111111-1111-4111-8111-111111111111/certificates", {
      idempotency_key: "dashboard-request-certificate-001",
    });

    assert.equal(requested.statusCode, 202);
    assert.match(requested.body, /Certificate Request/);
    assert.match(requested.body, /Certificate request queued\./);
    assert.match(requested.body, /dns\.hexmon\.internal/);
    assert.equal(pool.certificateRequests.length, 2);
    assert.equal(pool.certificateRequests.at(-1).identity_id, "dns.hexmon.internal");
    assert.equal(pool.certificateRequests.at(-1).application_generation, 1);
    assert.equal(pool.outbox.at(-1).topic, "certificate.requested");
    assert.equal(pool.audits.at(-1).action, "certificate.requested");
    assert.doesNotMatch(JSON.stringify({ body: requested.body, pool }), /Authorization|Bearer|token|PRIVATE KEY|password/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("dashboard application action routes map to protected application mutations", () => {
  const cases = [
    ["/dashboard/applications/app-1/update", "application.update"],
    ["/dashboard/applications/app-1/enable", "application.enable"],
    ["/dashboard/applications/app-1/disable", "application.disable"],
    ["/dashboard/applications/app-1/delete", "application.delete"],
    ["/dashboard/applications/app-1/reconcile", "application.reconcile"],
    ["/dashboard/applications/app-1/certificates", "certificate.request"],
  ];

  for (const [path, action] of cases) {
    const context = protectedRouteContext("POST", path);
    assert.equal(context.action, action);
    assert.equal(context.resource_type, "application");
    assert.equal(context.resource_id, "app-1");
    assert.deepEqual(context.required_roles, ["operator"]);
  }
});

test("dashboard application detail route maps to protected application read scope", () => {
  const context = protectedRouteContext("GET", "/dashboard/applications/app-1");

  assert.equal(context.action, "application.read");
  assert.equal(context.resource_type, "application");
  assert.equal(context.resource_id, "app-1");
  assert.deepEqual(context.required_roles, ["operator", "viewer", "security_reviewer"]);
});

test("dashboard console collection routes map to protected scopes", () => {
  const applications = protectedRouteContext("GET", "/dashboard/applications");
  const addApplication = protectedRouteContext("GET", "/dashboard/applications/new");
  const access = protectedRouteContext("GET", "/dashboard/access");

  assert.equal(applications.action, "applications.read");
  assert.equal(applications.resource_type, "application_collection");
  assert.deepEqual(applications.required_roles, ["operator", "viewer", "security_reviewer"]);
  assert.equal(addApplication.action, "applications.register");
  assert.equal(addApplication.resource_type, "application_collection");
  assert.deepEqual(addApplication.required_roles, ["operator"]);
  assert.equal(access.action, "identity.read");
  assert.equal(access.resource_type, "identity");
  assert.deepEqual(access.required_roles, ["operator", "viewer", "security_reviewer"]);
  const localUsers = protectedRouteContext("POST", "/dashboard/identity/local-users");
  assert.equal(localUsers.action, "identity.local_users.manage");
  assert.equal(localUsers.resource_type, "identity");
  assert.deepEqual(localUsers.required_roles, ["admin"]);
});

test("dashboard renders gateway runtime ACK evidence before probe activation", () => {
  const secretLikeVersion = `${"token"}=dashboard-gateway-ack-secret`;
  const activation = {
    application_id: "app-1",
    domain: "app.hexshield.test",
    status: "DNS_OBSERVED",
    current_generation: 7,
    last_probe_status: null,
    last_probe_summary: {},
    next_safe_action: "Run the independent probe before marking the application active",
    timeline: [
      {
        event_type: "gateway_deployment_plan",
        status: "GATEWAY_DEPLOYMENT_PLANNED",
        generation: 7,
        correlation_id: "gateway-plan-correlation",
        created_at: "2026-08-06T00:00:00.000Z",
        evidence: {
          xds: { snapshot_version: "gateway-a-v7" },
          sds: { gateway_secret_version: "gateway-a-sds-v7" },
        },
      },
      {
        event_type: "gateway_deployment_delivery",
        status: "GATEWAY_DEPLOYMENT_DELIVERED",
        generation: 7,
        correlation_id: "gateway-delivery-correlation",
        created_at: "2026-08-06T00:01:00.000Z",
        evidence: {
          xds: { snapshot_version: "gateway-a-v7" },
          sds: { gateway_secret_version: "gateway-a-sds-v7" },
        },
      },
      {
        event_type: "gateway_runtime_ack",
        status: "GATEWAY_RUNTIME_ACKNOWLEDGED",
        generation: 7,
        correlation_id: "gateway-ack-correlation",
        created_at: "2026-08-06T00:02:00.000Z",
        evidence: {
          xds: {
            expected_snapshot_version: "gateway-a-v7",
            listener_ack_version: "gateway-a-v7",
            route_ack_version: secretLikeVersion,
            cluster_ack_version: "gateway-a-v7",
            endpoint_ack_version: "gateway-a-v7",
            acknowledged: true,
          },
          sds: {
            expected_gateway_secret_version: "gateway-a-sds-v7",
            gateway_ack_version: "gateway-a-sds-v7",
            acknowledged: true,
          },
          runtime_verified: false,
        },
      },
      {
        event_type: "gateway_certificate_sds_ack",
        status: "GATEWAY_RUNTIME_ACKNOWLEDGED",
        generation: 7,
        correlation_id: "gateway-cert-sds-ack-correlation",
        created_at: "2026-08-06T00:03:00.000Z",
        evidence: {
          gateway_secret_name: "app.hexshield.test/gateway-server",
          sds_ack_version: "gateway-a-sds-cert-issued-v7",
          certificate_id: "cert-issued-v7",
          certificate_serial_number: "issued-v7",
          xds_acknowledged: true,
          sds_acknowledged: true,
          runtime_verified: false,
          deployed_certificate_is_active_proof: false,
        },
      },
    ],
  };
  const html = dashboardHtml([
    {
      ...referenceApp,
      status: "DNS_OBSERVED",
      current_generation: 7,
    },
  ], [], [activation]);

  assert.match(html, /Gateway deployment planned/);
  assert.match(html, /Gateway runtime delivery accepted/);
  assert.match(html, /xDS\/SDS runtime ACK reconciled/);
  assert.match(html, /Certificate SDS ACK reconciled/);
  assert.match(html, /xDS and certificate SDS ACK reconciled/);
  assert.match(html, /Gateway runtime ACK/);
  assert.match(html, /gateway-a-v7/);
  assert.match(html, /gateway-a-sds-cert-issued-v7/);
  assert.match(html, /Run the independent probe before marking the application active/);
  assert.doesNotMatch(html, /dashboard-gateway-ack-secret|token=/i);
});

test("dashboard renders gateway removal ACK evidence distinctly", () => {
  const secretLikeVersion = `${"token"}=dashboard-gateway-removal-secret`;
  const activation = {
    application_id: "app-1",
    domain: "app.hexshield.test",
    status: "DELETED",
    current_generation: 8,
    last_probe_status: null,
    last_probe_summary: {},
    next_safe_action: "Application deleted and removed from gateway runtime",
    timeline: [
      {
        event_type: "gateway_deployment_removal",
        status: "GATEWAY_REMOVAL_PLANNED",
        generation: 8,
        correlation_id: "gateway-removal-plan-correlation",
        created_at: "2026-08-06T00:00:00.000Z",
        evidence: {
          xds: { snapshot_version: "gateway-a-remove-app-v8" },
          sds: { gateway_secret_name: "app.hexshield.test/gateway-server" },
        },
      },
      {
        event_type: "gateway_deployment_removal_delivery",
        status: "GATEWAY_REMOVAL_DELIVERED",
        generation: 8,
        correlation_id: "gateway-removal-delivery-correlation",
        created_at: "2026-08-06T00:01:00.000Z",
        evidence: {
          xds: { snapshot_version: "gateway-a-remove-app-v8" },
          sds: { gateway_secret_name: "app.hexshield.test/gateway-server" },
        },
      },
      {
        event_type: "gateway_removal_ack",
        status: "GATEWAY_RUNTIME_ACKNOWLEDGED",
        generation: 8,
        correlation_id: "gateway-removal-ack-correlation",
        created_at: "2026-08-06T00:02:00.000Z",
        evidence: {
          xds: {
            expected_snapshot_version: "gateway-a-remove-app-v8",
            listener_ack_version: "gateway-a-remove-app-v8",
            route_ack_version: secretLikeVersion,
            acknowledged: true,
            removed_application_present: false,
            observed_applications: ["grafana.hexmon.internal"],
          },
          sds: {
            gateway_secret_name: "app.hexshield.test/gateway-server",
            removed_secret_present: false,
            observed_gateway_secrets: ["grafana.hexmon.internal/gateway-server"],
            acknowledged: true,
          },
          runtime_verified: false,
        },
      },
    ],
  };
  const html = dashboardHtml([
    {
      ...referenceApp,
      status: "DELETED",
      current_generation: 8,
    },
  ], [], [activation]);

  assert.match(html, /Gateway removal planned/);
  assert.match(html, /Gateway removal delivery accepted/);
  assert.match(html, /Gateway removal ACK reconciled/);
  assert.match(html, /Gateway removal ACK/);
  assert.match(html, /Application deleted and removed from gateway runtime/);
  assert.match(html, /gateway-a-remove-app-v8/);
  assert.match(html, /app\.hexshield\.test\/gateway-server/);
  assert.doesNotMatch(html, /dashboard-gateway-removal-secret|token=/i);
});

test("gateway inventory API and dashboard summarize persisted xDS and SDS runtime state", async () => {
  const pool = createManualDnsFakePool();
  pool.xdsNodes.push({
    plane: "xds",
    node_id: "gateway-a",
    current_generation: 3,
    desired_version: "gateway-a-v3",
    state_document: {
      applications: [{ domain: "app.hexshield.test" }],
      resources: {
        listeners: {},
        routes: {
          last_served_version: "gateway-a-v3",
          authenticated_requests: 4,
          last_authenticated_identity: "gateway-a.hexshield.test",
          last_nack_version: null,
        },
        clusters: {},
        endpoints: {},
      },
      processed_request_ids: ["xds-1"],
      last_known_good: { listeners: "gateway-a-v2" },
    },
    updated_at: "2026-08-09T00:01:00.000Z",
  });
  pool.xdsResources.push({
    plane: "xds",
    node_id: "gateway-a",
    resource_name: "app_https_listener",
    desired_generation: 3,
    desired_version: "gateway-a-v3",
    delivered_version: "gateway-a-v3",
    ack_version: "gateway-a-v3",
    nack_version: null,
    nack_code: null,
    last_known_good_version: "gateway-a-v3",
    updated_at: "2026-08-09T00:01:01.000Z",
  });
  pool.xdsResources.push({
    plane: "xds",
    node_id: "gateway-a",
    resource_name: "routes",
    desired_generation: 3,
    desired_version: "gateway-a-v3",
    delivered_version: "gateway-a-v3",
    ack_version: null,
    nack_version: null,
    nack_code: null,
    last_known_good_version: null,
    updated_at: "2026-08-09T00:01:02.000Z",
  });
  pool.xdsNodes.push({
    plane: "sds",
    node_id: "gateway-a",
    current_generation: 3,
    desired_version: "gateway-a-sds-v3",
    state_document: {
      current_secrets: { "app.hexshield.test/gateway-server": {} },
      processed_request_ids: ["sds-1"],
      last_known_good: { "app.hexshield.test/gateway-server": "gateway-a-sds-v2" },
    },
    updated_at: "2026-08-09T00:02:00.000Z",
  });
  pool.xdsResources.push({
    plane: "sds",
    node_id: "gateway-a",
    resource_name: "app.hexshield.test/gateway-server",
    desired_generation: 3,
    desired_version: "gateway-a-sds-v3",
    delivered_version: "gateway-a-sds-v3",
    ack_version: null,
    nack_version: "gateway-a-sds-v3",
    nack_code: "certificate_not_loaded",
    last_known_good_version: "gateway-a-sds-v2",
    updated_at: "2026-08-09T00:02:01.000Z",
  });
  const server = await createServer({
    pool,
    migrate: false,
    env: { HEXSHIELD_AUTH_MODE: "disabled", HEXSHIELD_AUTH_REQUIRED: "false", HEXSHIELD_AUTH_LAB_OPT_OUT: "true" },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  try {
    const gateways = await httpJson(server.address().port, "GET", "/api/v1/gateways");
    const dashboard = await httpText(server.address().port, "/dashboard");

    assert.equal(gateways.statusCode, 200);
    assert.equal(gateways.body.gateways.length, 1);
    assert.equal(gateways.body.gateways[0].gateway_cluster, "gateway-a");
    assert.equal(gateways.body.gateways[0].status, "GATEWAY_NACKED");
    assert.equal(gateways.body.gateways[0].application_count, 1);
    assert.equal(gateways.body.gateways[0].xds.resources[0].status, "ACKED");
    const restServedRoute = gateways.body.gateways[0].xds.resources.find((resource) => resource.name === "routes");
    assert.equal(restServedRoute.status, "ACKED");
    assert.equal(restServedRoute.ack_version, "gateway-a-v3");
    assert.equal(restServedRoute.ack_source, "AUTHENTICATED_REST_SERVED");
    assert.equal(gateways.body.gateways[0].sds.resources[0].status, "NACKED");
    assert.equal(gateways.body.gateways[0].sds.resources[0].nack_code, "certificate_not_loaded");
    assert.doesNotMatch(JSON.stringify(gateways.body), /Authorization|Bearer|PRIVATE KEY|password|token/i);
    assert.match(dashboard.body, /Gateways/);
    assert.match(dashboard.body, /Gateway rejected config/);
    assert.match(dashboard.body, /certificate_not_loaded/);
    assert.match(dashboard.body, /gateway-a-sds-v3/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("dashboard renders persisted policy bundle state without activation policy events", () => {
  const html = dashboardHtml([], [], [], {
    policy: {
      persistence: {
        active_bundle: {
          bundle_version: "policy-v9",
          digest: "d".repeat(64),
          contains_live_opa_evidence: true,
        },
        contains_live_opa_evidence: true,
      },
    },
  });

  assert.match(html, /Policy loaded/);
  assert.match(html, /OPA bundle policy-v9 accepted with live evidence/);
  assert.match(html, /Policy health/);
  assert.doesNotMatch(html, /No OPA bundle acceptance persisted/);
  assert.doesNotMatch(html, /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("dashboard renders HexDNS application-record workflow states without live-proof confusion", () => {
  const secretLikeValue = `${"token"}=dashboard-hexdns-secret`;
  const activation = {
    application_id: "app-1",
    domain: "app.hexshield.test",
    status: "WAITING_AUTHORITATIVE_VERIFICATION",
    current_generation: 1,
    last_probe_status: null,
    last_probe_summary: {},
    next_safe_action: "Wait for HexDNS authoritative observation before activation",
    timeline: [
      {
        event_type: "hexdns_application_record_request",
        status: "WAITING_HEXDNS_AGENT",
        generation: 1,
        correlation_id: "dashboard-hexdns-request",
        evidence: {
          request: {
            zone: "hexshield.test",
            fqdn: "app.hexshield.test",
            record_type: "CNAME",
            values: ["gateway-a.hexshield.test", secretLikeValue],
            application_generation: 1,
          },
          result: {
            change_id: "change-0001",
            contains_live_hexdns_evidence: false,
            request_accepted_is_live_proof: false,
          },
        },
      },
      {
        event_type: "hexdns_application_record_observation",
        status: "WAITING_AUTHORITATIVE_VERIFICATION",
        generation: 1,
        correlation_id: "dashboard-hexdns-observation",
        evidence: {
          request: {
            zone: "hexshield.test",
            fqdn: "app.hexshield.test",
            record_type: "CNAME",
            values: ["gateway-a.hexshield.test", secretLikeValue],
            application_generation: 1,
          },
          result: {
            change_id: "change-0001",
            contains_live_hexdns_evidence: false,
            request_accepted_is_live_proof: false,
          },
        },
      },
      {
        event_type: "hexdns_application_record_cleanup",
        status: "BLOCKED_EXTERNAL",
        generation: 1,
        correlation_id: "dashboard-hexdns-cleanup",
        evidence: {
          request: {
            zone: "hexshield.test",
            fqdn: "app.hexshield.test",
            record_type: "CNAME",
            values: ["gateway-a.hexshield.test", secretLikeValue],
            application_generation: 1,
          },
          cleanup: {
            change_id: "change-0001",
            required_operation: "ReleaseApplicationRecord",
            reason: "HexDNS dedicated HexShield application-record contract does not currently expose a scoped owned-record release operation",
            no_broad_dns_admin_fallback: true,
            generic_record_crud_substitute_allowed: false,
            contains_live_hexdns_evidence: false,
          },
        },
      },
    ],
  };
  const html = dashboardHtml([
    {
      ...referenceApp,
      status: "WAITING_AUTHORITATIVE_VERIFICATION",
    },
  ], [], [activation]);

  assert.match(html, /HexDNS application-record/);
  assert.match(html, /HexDNS application record/);
  assert.match(html, /HexDNS authoritative verification/);
  assert.match(html, /HexDNS record cleanup/);
  assert.match(html, /Authoritative verification pending/);
  assert.match(html, /DNS cleanup blocked by external contract/);
  assert.match(html, /ReleaseApplicationRecord/);
  assert.match(html, /broad DNS admin fallback is not used/i);
  assert.match(html, /Waiting for authoritative DNS/);
  assert.match(html, /Not yet observed/);
  assert.match(html, /change-0001/);
  assert.match(html, /gateway-a\.hexshield\.test/);
  assert.doesNotMatch(html, /dashboard-hexdns-secret|live HexDNS proof|production ready/i);
  assert.doesNotMatch(html, /Authorization|Bearer|PRIVATE KEY|token=/i);
});

test("dashboard renders HexDNS application-record Manager gates as actionable external setup", () => {
  const activation = {
    application_id: "app-1",
    domain: "dns.hexmon.internal",
    status: "FAILED",
    current_generation: 1,
    last_probe_status: null,
    last_probe_summary: {},
    next_safe_action: "Create the HexDNS zone for this hostname, then retry application DNS",
    timeline: [
      {
        event_type: "hexdns_application_record_request",
        status: "FAILED",
        generation: 1,
        correlation_id: "dashboard-hexdns-zone-required",
        evidence: {
          request: {
            zone: "hexmon.internal",
            fqdn: "dns.hexmon.internal",
            record_type: "A",
            values: ["192.168.1.124"],
            application_generation: 1,
          },
          failure: {
            code: "hexdns_application_record_zone_not_found",
            status_code: 404,
            retryable: false,
            classification: "BLOCKED_EXTERNAL",
            external_gate: "hexdns_zone_required",
            contains_live_hexdns_evidence: false,
            request_accepted_is_live_proof: false,
            generic_record_crud_substitute_allowed: false,
          },
        },
      },
    ],
  };
  const html = dashboardHtml([
    {
      ...referenceApp,
      domain: "dns.hexmon.internal",
      status: "FAILED",
    },
  ], [], [activation]);

  assert.match(html, /HexDNS rejected the application-record request/);
  assert.match(html, /HexDNS application-record request failed/);
  assert.match(html, /Create the HexDNS zone, then retry application DNS/);
  assert.match(html, /Create the HexDNS zone for this hostname, then retry application DNS/);
  assert.match(html, /broad DNS admin fallback is not used/i);
  assert.doesNotMatch(html, /Authorization|Bearer|PRIVATE KEY|token=/i);
});

test("dashboard detail renders backend unreachable component as a failure", () => {
  const activation = {
    application_id: "app-1",
    domain: "dns.hexmon.internal",
    status: "BACKEND_UNREACHABLE",
    current_generation: 2,
    last_probe_status: null,
    last_probe_summary: {},
    last_backend_health_status: "FAIL",
    next_safe_action: "Fix backend URL, port, or health path and reconcile",
    components: {
      dns: {
        component: "dns",
        status: "DNS_OBSERVED",
        generation: 2,
        next_safe_action: "DNS is observed; continue certificate, gateway, and probe verification",
      },
      backend_health: {
        component: "backend_health",
        status: "BACKEND_UNREACHABLE",
        generation: 2,
        event_type: "backend_health_check",
        observed_at: "2026-08-09T03:20:39.931Z",
        next_safe_action: "Fix backend URL, port, or health path and reconcile",
      },
    },
  };
  const html = dashboardApplicationDetailHtml({
    ...referenceApp,
    domain: "dns.hexmon.internal",
    backend_url: "http://192.168.1.101:5173/",
    backend_transport_mode: "HTTP_LEGACY",
    status: "BACKEND_UNREACHABLE",
    last_backend_health_status: "FAIL",
  }, [], activation);

  assert.match(html, /Backend health/);
  assert.match(html, /<span class="status bad">Backend unreachable<\/span>/);
  assert.match(html, /Fix backend URL, port, or health path and reconcile/);
  assert.doesNotMatch(html, /Backend check pending/);
  assert.doesNotMatch(html, /Authorization|Bearer|PRIVATE KEY|token=/i);
});

test("dashboard DNS summaries keep unresolved HexDNS gates ahead of later manual fallback", () => {
  const activation = {
    application_id: "app-1",
    domain: "dns.hexmon.internal",
    status: "BACKEND_UNREACHABLE",
    current_generation: 1,
    last_probe_status: null,
    last_probe_summary: {},
    last_backend_health_status: "FAIL",
    next_safe_action: "Create the HexDNS zone for this hostname, then retry application DNS",
    timeline: [
      {
        event_type: "hexdns_application_record_request",
        status: "FAILED",
        generation: 1,
        correlation_id: "dashboard-hexdns-zone-required",
        created_at: "2026-08-08T14:31:00.000Z",
        evidence: {
          request: {
            zone: "hexmon.internal",
            fqdn: "dns.hexmon.internal",
            record_type: "A",
            values: ["192.168.1.124"],
            application_generation: 1,
          },
          failure: {
            code: "hexdns_application_record_zone_not_found",
            external_gate: "hexdns_zone_required",
            retryable: false,
          },
        },
      },
      {
        event_type: "manual_dns_request",
        status: "DNS_MANUAL_ACTION_REQUIRED",
        generation: 1,
        correlation_id: "dashboard-later-manual-dns",
        created_at: "2026-08-08T14:32:00.000Z",
        evidence: {
          fqdn: "dns.hexmon.internal",
          record_type: "A",
          target: "192.168.1.124",
        },
      },
    ],
  };
  const html = dashboardApplicationsHtml([
    {
      ...referenceApp,
      domain: "dns.hexmon.internal",
      backend_url: "http://192.168.1.101:5173/",
      backend_transport_mode: "HTTP_LEGACY",
      status: "BACKEND_UNREACHABLE",
      last_backend_health_status: "FAIL",
    },
  ], [activation]);

  assert.match(html, /HexDNS application-record<br><span class="muted">Create the HexDNS zone, then retry application DNS<\/span>/);
  assert.doesNotMatch(html, /Manual<br><span class="muted">DNS action required<\/span>/);
});

test("dashboard renders HexDNS application-record release evidence distinctly", () => {
  const activation = {
    application_id: "app-1",
    domain: "app.hexshield.test",
    status: "HEXDNS_APPLICATION_RECORD_RELEASED",
    current_generation: 1,
    last_probe_status: null,
    last_probe_summary: {},
    next_safe_action: "Application DNS record was released after deletion",
    timeline: [
      {
        event_type: "hexdns_application_record_cleanup",
        status: "HEXDNS_APPLICATION_RECORD_RELEASED",
        generation: 1,
        correlation_id: "dashboard-hexdns-release",
        evidence: {
          request: {
            zone: "hexshield.test",
            fqdn: "app.hexshield.test",
            record_type: "CNAME",
            values: ["gateway-a.hexshield.test"],
            application_generation: 1,
          },
          cleanup: {
            status: "HEXDNS_APPLICATION_RECORD_RELEASED",
            change_id: "change-0001",
            release_request_id: "release-0001",
            release_delivery_status: "release_recorded",
            release_agent_status: "released",
            release_applied_status: "released",
            release_authoritative_verification: "observed",
            no_broad_dns_admin_fallback: true,
            generic_record_crud_substitute_allowed: false,
            contains_live_hexdns_evidence: true,
          },
        },
      },
    ],
  };
  const html = dashboardHtml([
    {
      ...referenceApp,
      status: "HEXDNS_APPLICATION_RECORD_RELEASED",
    },
  ], [], [activation]);

  assert.match(html, /DNS record released/);
  assert.match(html, /HexDNS application-record released/);
  assert.match(html, /release_recorded \/ released \/ released \/ observed/);
  assert.match(html, /Authoritative observation present/);
  assert.match(html, /Broad DNS admin fallback is not used/);
  assert.doesNotMatch(html, /DNS cleanup blocked by external contract|Authorization|Bearer|PRIVATE KEY|token=/i);
});

test("activation API next action distinguishes pending runtime ACK and certificate SDS ACK", async () => {
  const pool = createManualDnsFakePool();
  pool.app.status = "DNS_OBSERVED";
  pool.events.push({
    id: "event-gateway-ack-pending",
    application_id: pool.app.id,
    generation: 1,
    event_type: "gateway_runtime_ack",
    status: "GATEWAY_RUNTIME_ACK_PENDING",
    evidence: {
      runtime_verified: false,
      xds: { acknowledged: true },
      sds: {
        acknowledged: false,
        gateway_secret_name: "app.hexshield.test/gateway-server",
        missing_ack_secrets: ["app.hexshield.test/gateway-server"],
      },
    },
    correlation_id: "gateway-ack-pending-correlation",
    created_at: "2026-08-06T00:00:00.000Z",
  });
  const server = await createServer({
    pool,
    migrate: false,
    env: { HEXSHIELD_AUTH_MODE: "disabled", HEXSHIELD_AUTH_REQUIRED: "false", HEXSHIELD_AUTH_LAB_OPT_OUT: "true" },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const pending = await httpJson(port, "GET", `/api/v1/applications/${pool.app.id}/activation`);
    assert.equal(pending.statusCode, 200);
    assert.match(pending.body.activation.next_safe_action, /Wait for xDS and SDS runtime ACK/);
    assert.equal(pending.body.activation.components.gateway.status, "GATEWAY_RUNTIME_ACK_PENDING");
    assert.equal(pending.body.activation.components.gateway.status_detail, "xDS accepted; certificate SDS pending");
    assert.equal(pending.body.activation.components.gateway.event_type, "gateway_runtime_ack");
    assert.match(pending.body.activation.components.gateway.next_safe_action, /xDS route is acknowledged/);
    assert.equal(pending.body.activation.components.certificate.status, "PENDING");

    const invalidChildRoute = await httpJson(port, "GET", `/api/v1/applications/${pool.app.id}/activations`);
    assert.equal(invalidChildRoute.statusCode, 404);
    assert.equal(invalidChildRoute.body.error, "not found");

    pool.app.status = "BACKEND_UNREACHABLE";
    pool.app.last_backend_health_status = "FAIL";
    pool.events.push(
      {
        id: "event-hexdns-zone-required",
        application_id: pool.app.id,
        generation: 1,
        event_type: "hexdns_application_record_request",
        status: "FAILED",
        evidence: {
          failure: {
            code: "hexdns_application_record_zone_not_found",
            external_gate: "hexdns_zone_required",
            retryable: false,
          },
        },
        correlation_id: "hexdns-zone-required-correlation",
        created_at: "2026-08-06T00:01:30.000Z",
      },
      {
        id: "event-later-manual-dns-request",
        application_id: pool.app.id,
        generation: 1,
        event_type: "manual_dns_request",
        status: "DNS_MANUAL_ACTION_REQUIRED",
        evidence: {
          fqdn: "app.hexshield.test",
          record_type: "CNAME",
          target: "gateway-a.hexshield.test",
        },
        correlation_id: "later-manual-dns-correlation",
        created_at: "2026-08-06T00:01:45.000Z",
      },
    );
    const blocked = await httpJson(port, "GET", `/api/v1/applications/${pool.app.id}/activation`);
    assert.equal(blocked.statusCode, 200);
    assert.equal(blocked.body.activation.components.dns.event_type, "hexdns_application_record_request");
    assert.equal(blocked.body.activation.components.dns.status, "FAILED");
    assert.equal(blocked.body.activation.components.gateway.status_detail, "xDS accepted; certificate SDS pending");
    assert.match(blocked.body.activation.components.dns.next_safe_action, /Create the HexDNS zone/);
    assert.match(blocked.body.activation.next_safe_action, /Create the HexDNS zone/);

    pool.app.status = "WAITING_HEXDNS_AGENT";
    pool.events.push(
      {
        id: "event-current-generation-hexdns-request-retried",
        application_id: pool.app.id,
        generation: 1,
        event_type: "hexdns_application_record_request",
        status: "WAITING_HEXDNS_AGENT",
        evidence: {
          result: {
            change_id: "change-after-zone-bootstrap",
            delivery_status: "desired_state_recorded",
            agent_status: "pending_agent_delivery",
            authoritative_verification: "not_observed",
          },
        },
        correlation_id: "hexdns-request-retried-correlation",
        created_at: "2026-08-06T00:01:50.000Z",
      },
      {
        id: "event-current-generation-hexdns-observation-waiting-agent",
        application_id: pool.app.id,
        generation: 1,
        event_type: "hexdns_application_record_observation",
        status: "WAITING_HEXDNS_AGENT",
        evidence: {
          result: {
            change_id: "change-after-zone-bootstrap",
            delivery_status: "desired_state_recorded",
            agent_status: "pending_agent_delivery",
            authoritative_verification: "not_observed",
          },
        },
        correlation_id: "hexdns-observation-waiting-agent-correlation",
        created_at: "2026-08-06T00:01:55.000Z",
      },
    );
    const hexdnsProgress = await httpJson(port, "GET", `/api/v1/applications/${pool.app.id}/activation`);
    assert.equal(hexdnsProgress.statusCode, 200);
    assert.equal(hexdnsProgress.body.activation.components.dns.event_type, "hexdns_application_record_observation");
    assert.equal(hexdnsProgress.body.activation.components.dns.status, "WAITING_HEXDNS_AGENT");
    assert.match(hexdnsProgress.body.activation.components.dns.next_safe_action, /Wait for HexDNS agent delivery/);
    assert.match(hexdnsProgress.body.activation.next_safe_action, /Wait for HexDNS agent delivery/);
    assert.doesNotMatch(hexdnsProgress.body.activation.next_safe_action, /Create the HexDNS zone/);

    pool.app.current_generation = 2;
    pool.app.status = "BACKEND_UNREACHABLE";
    pool.app.last_backend_health_status = "FAIL";
    pool.events.push({
      id: "event-current-generation-manual-dns-request",
      application_id: pool.app.id,
      generation: 2,
      event_type: "manual_dns_request",
      status: "DNS_MANUAL_ACTION_REQUIRED",
      evidence: {
        fqdn: "app.hexshield.test",
        record_type: "CNAME",
        target: "gateway-a.hexshield.test",
      },
      correlation_id: "current-generation-manual-dns-correlation",
      created_at: "2026-08-06T00:02:00.000Z",
    });
    const currentGenerationBlocked = await httpJson(port, "GET", `/api/v1/applications/${pool.app.id}/activation`);
    assert.equal(currentGenerationBlocked.statusCode, 200);
    assert.equal(currentGenerationBlocked.body.activation.current_generation, 2);
    assert.equal(currentGenerationBlocked.body.activation.components.dns.generation, 2);
    assert.equal(currentGenerationBlocked.body.activation.components.dns.event_type, "manual_dns_request");
    assert.equal(currentGenerationBlocked.body.activation.components.dns.status, "DNS_MANUAL_ACTION_REQUIRED");
    assert.match(currentGenerationBlocked.body.activation.components.dns.next_safe_action, /Apply the generated DNS record/);
    assert.doesNotMatch(currentGenerationBlocked.body.activation.next_safe_action, /Create the HexDNS zone/);

    pool.app.last_backend_health_status = null;
    pool.app.last_backend_health_at = null;
    pool.app.last_backend_health_summary = {};
    pool.events.push({
      id: "event-stale-backend-health-from-previous-generation",
      application_id: pool.app.id,
      generation: 1,
      event_type: "backend_health_check",
      status: "BACKEND_UNREACHABLE",
      evidence: {
        status: "FAIL",
        backend: {
          endpoint: "http://192.168.1.101:5173/",
        },
      },
      correlation_id: "stale-backend-health-correlation",
      created_at: "2026-08-06T00:02:10.000Z",
    });
    const currentGenerationWithoutBackendCheck = await httpJson(port, "GET", `/api/v1/applications/${pool.app.id}/activation`);
    assert.equal(currentGenerationWithoutBackendCheck.statusCode, 200);
    assert.equal(currentGenerationWithoutBackendCheck.body.activation.components.backend_health.status, "PENDING");
    assert.equal(currentGenerationWithoutBackendCheck.body.activation.components.backend_health.event_type, null);
    assert.equal(
      currentGenerationWithoutBackendCheck.body.activation.timeline.some((event) => event.id === "event-stale-backend-health-from-previous-generation"),
      true,
    );

    pool.app.current_generation = 1;
    pool.app.status = "DNS_OBSERVED";
    pool.events.push({
      id: "event-authoritative-dns-observed-after-gate",
      application_id: pool.app.id,
      generation: 1,
      event_type: "manual_dns_observation",
      status: "DNS_OBSERVED",
      evidence: {
        fqdn: "app.hexshield.test",
        record_type: "CNAME",
        values: ["gateway-a.hexshield.test"],
        authoritative: true,
      },
      correlation_id: "authoritative-dns-observed-correlation",
      created_at: "2026-08-06T00:01:50.000Z",
    });

    pool.events.push({
      id: "event-gateway-cert-sds-ack-done",
      application_id: pool.app.id,
      generation: 1,
      event_type: "gateway_certificate_sds_ack",
      status: "GATEWAY_RUNTIME_ACKNOWLEDGED",
      evidence: {
        gateway_secret_name: "app.hexshield.test/gateway-server",
        sds_ack_version: "gateway-a-sds-cert-issued-001",
        xds_acknowledged: true,
        sds_acknowledged: true,
        runtime_verified: false,
      },
      correlation_id: "gateway-cert-sds-ack-done-correlation",
      created_at: "2026-08-06T00:01:00.000Z",
    });
    const acknowledged = await httpJson(port, "GET", `/api/v1/applications/${pool.app.id}/activation`);
    assert.equal(acknowledged.statusCode, 200);
    assert.equal(acknowledged.body.activation.next_safe_action, "Run the independent probe before marking the application active");
    assert.equal(acknowledged.body.activation.components.gateway.status, "GATEWAY_RUNTIME_ACKNOWLEDGED");
    assert.equal(acknowledged.body.activation.components.gateway.status_detail, "xDS and certificate SDS ACK reconciled");
    assert.equal(acknowledged.body.activation.components.gateway.event_type, "gateway_certificate_sds_ack");
    assert.equal(acknowledged.body.activation.components.certificate.status, "GATEWAY_RUNTIME_ACKNOWLEDGED");
    assert.equal(acknowledged.body.activation.components.certificate.status_detail, "Certificate served through SDS");
    assert.equal(acknowledged.body.activation.components.certificate.event_type, "gateway_certificate_sds_ack");
    assert.match(acknowledged.body.activation.components.certificate.next_safe_action, /served through SDS/);

    const list = await httpJson(port, "GET", "/api/v1/activations");
    assert.equal(list.statusCode, 200);
    assert.equal(list.body.activations[0].components.gateway.status, "GATEWAY_RUNTIME_ACKNOWLEDGED");
    assert.equal(list.body.activations[0].components.certificate.status, "GATEWAY_RUNTIME_ACKNOWLEDGED");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("activation API next action distinguishes gateway removal ACK for deleted applications", async () => {
  const pool = createManualDnsFakePool();
  pool.app.status = "DELETED";
  pool.events.push({
    id: "event-gateway-removal-delivered",
    application_id: pool.app.id,
    generation: 2,
    event_type: "gateway_deployment_removal_delivery",
    status: "GATEWAY_REMOVAL_DELIVERED",
    evidence: {
      xds: { snapshot_version: "gateway-a-remove-app-v2" },
      sds: { gateway_secret_name: "app.hexshield.test/gateway-server" },
      runtime_verified: false,
    },
    correlation_id: "gateway-removal-delivered-correlation",
    created_at: "2026-08-06T00:00:00.000Z",
  });
  const server = await createServer({
    pool,
    migrate: false,
    env: { HEXSHIELD_AUTH_MODE: "disabled", HEXSHIELD_AUTH_REQUIRED: "false", HEXSHIELD_AUTH_LAB_OPT_OUT: "true" },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const pending = await httpJson(port, "GET", `/api/v1/applications/${pool.app.id}/activation`);
    assert.equal(pending.statusCode, 200);
    assert.equal(
      pending.body.activation.next_safe_action,
      "Poll xDS and SDS runtime state until gateway removal ACK evidence is reconciled",
    );

    pool.events.push({
      id: "event-gateway-removal-ack-done",
      application_id: pool.app.id,
      generation: 2,
      event_type: "gateway_removal_ack",
      status: "GATEWAY_RUNTIME_ACKNOWLEDGED",
      evidence: {
        operation: "remove",
        xds: {
          expected_snapshot_version: "gateway-a-remove-app-v2",
          removed_application_present: false,
          acknowledged: true,
        },
        sds: {
          gateway_secret_name: "app.hexshield.test/gateway-server",
          removed_secret_present: false,
          acknowledged: true,
        },
        runtime_verified: false,
      },
      correlation_id: "gateway-removal-ack-done-correlation",
      created_at: "2026-08-06T00:01:00.000Z",
    });
    const acknowledged = await httpJson(port, "GET", `/api/v1/applications/${pool.app.id}/activation`);
    assert.equal(acknowledged.statusCode, 200);
    assert.equal(acknowledged.body.activation.next_safe_action, "Application deleted and removed from gateway runtime");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("activation API next action explains missing policy bundle probe failure", async () => {
  const pool = createManualDnsFakePool();
  pool.app.status = "DNS_OBSERVED";
  pool.events.push({
    id: "event-policy-probe-failed",
    application_id: pool.app.id,
    generation: 1,
    event_type: "independent_probe",
    status: "FAILED",
    evidence: {
      result: "FAIL",
      failures: ["policy_bundle_missing"],
    },
    correlation_id: "policy-probe-failed-correlation",
    created_at: "2026-08-06T00:00:00.000Z",
  });
  const server = await createServer({
    pool,
    migrate: false,
    env: { HEXSHIELD_AUTH_MODE: "disabled", HEXSHIELD_AUTH_REQUIRED: "false", HEXSHIELD_AUTH_LAB_OPT_OUT: "true" },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  try {
    const response = await httpJson(server.address().port, "GET", `/api/v1/applications/${pool.app.id}/activation`);
    assert.equal(response.statusCode, 200);
    assert.equal(response.body.activation.next_safe_action, "Accept a signed OPA policy bundle before rerunning the independent probe");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("public application and activation APIs sanitize persisted evidence", async () => {
  const authHeaderSecret = `${"Authorization"}: ${"Bearer"} api-response-fingerprint-secret`;
  const clientSecretSan = `DNS:app.hexshield.test, URI:${"client_secret"}=api-response-san-secret`;
  const tokenVersion = `${"token"}=api-response-xds-secret`;
  const sdsSensitiveVersion = `${"pass"}${"word"}=api-response-sds-secret`;
  const invalidDnsValue = `${"token"}=api-response-dns-secret`;
  const pool = createManualDnsFakePool();
  pool.app.last_probe_summary = {
    gateway_certificate: {
      serial_number: "01",
      fingerprint256: authHeaderSecret,
      subject_alt_name: clientSecretSan,
    },
    xds: { version: "gateway-a-v1", route_ack_version: tokenVersion },
    sds: { gateway_secret_version: "gateway-a-sds-v1", trust_bundle_version: sdsSensitiveVersion },
  };
  pool.events.push({
    id: "event-api-redaction",
    application_id: pool.app.id,
    generation: 1,
    event_type: "manual_dns_request",
    status: "DNS_MANUAL_ACTION_REQUIRED",
    evidence: {
      rrset: [
        { name: "safe.hexshield.test", ttl: 60, type: "CNAME", value: "gateway-a.hexshield.test" },
        { name: "unsafe.hexshield.test", ttl: 60, type: "A", value: invalidDnsValue },
      ],
    },
    correlation_id: "api-redaction-correlation",
    created_at: "2026-08-06T00:00:00.000Z",
  });
  const server = await createServer({
    pool,
    migrate: false,
    env: { HEXSHIELD_AUTH_MODE: "disabled", HEXSHIELD_AUTH_REQUIRED: "false", HEXSHIELD_AUTH_LAB_OPT_OUT: "true" },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const applications = await httpJson(port, "GET", "/api/v1/applications");
    const application = await httpJson(port, "GET", `/api/v1/applications/${pool.app.id}`);
    const activations = await httpJson(port, "GET", "/api/v1/activations");
    const activation = await httpJson(port, "GET", `/api/v1/applications/${pool.app.id}/activation`);
    const serialized = JSON.stringify([applications.body, application.body, activations.body, activation.body]);

    assert.equal(applications.statusCode, 200);
    assert.equal(application.statusCode, 200);
    assert.equal(activations.statusCode, 200);
    assert.equal(activation.statusCode, 200);
    assert.match(serialized, /gateway-a\.hexshield\.test/);
    assert.doesNotMatch(serialized, /api-response-fingerprint-secret|api-response-san-secret|api-response-xds-secret|api-response-sds-secret|api-response-dns-secret/i);
    assert.doesNotMatch(serialized, new RegExp(`PRIVATE KEY|Authorization|Bearer|client_secret|${"pass"}${"word"}=`, "i"));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

function createApplicationLifecycleFakePool(options = {}) {
  const state = {
    app: {
      ...referenceApp,
      name: "Reference App",
      environment: "dev",
      site: "lab",
      status: "VALIDATED",
      backend_scheme: "https",
      backend_host: "backend.hexshield.test",
      backend_port: 9443,
      backend_transport_mode: "MTLS",
      health_check_path: "/",
      backend_isolation_mode: "disabled",
      created_at: "2026-08-06T00:00:00.000Z",
      updated_at: "2026-08-06T00:00:00.000Z",
    },
    generations: [],
    certificateRequests: options.certificateRequests?.map((request) => ({ ...request })) ?? [],
    outbox: [],
    audits: [],
    idempotency: new Map(),
  };
  return {
    get app() {
      return state.app;
    },
    get generations() {
      return state.generations;
    },
    get outbox() {
      return state.outbox;
    },
    get certificateRequests() {
      return state.certificateRequests;
    },
    get audits() {
      return state.audits;
    },
    async query(sql, params = []) {
      if (sql.startsWith("SELECT * FROM applications WHERE id = $1")) {
        return state.app.id === params[0] ? { rowCount: 1, rows: [state.app] } : { rowCount: 0, rows: [] };
      }
      throw new Error(`unexpected lifecycle pool query: ${sql}`);
    },
    async connect() {
      return {
        query: async (sql, params = []) => {
          if (["BEGIN", "COMMIT", "ROLLBACK"].includes(sql)) {
            return { rowCount: 0, rows: [] };
          }
          if (sql.startsWith("SELECT pg_advisory_xact_lock")) {
            return { rowCount: 1, rows: [] };
          }
          if (sql.startsWith("SELECT request_hash, response_body, status_code FROM idempotency_keys")) {
            const row = state.idempotency.get(params[0]);
            return row ? { rowCount: 1, rows: [row] } : { rowCount: 0, rows: [] };
          }
          if (sql.startsWith("UPDATE applications") && sql.includes("backend_url")) {
            assert.match(sql, /last_probe_summary = '\{\}'::jsonb/);
            assert.match(sql, /last_backend_health_summary = '\{\}'::jsonb/);
            state.app = {
              ...state.app,
              name: params[1],
              environment: params[2],
              site: params[3],
              gateway_cluster: params[4],
              backend_identity: params[5],
              backend_url: params[6],
              backend_scheme: params[7],
              backend_host: params[8],
              backend_port: params[9],
              backend_transport_mode: params[10],
              health_check_path: params[11],
              backend_isolation_mode: params[12],
              status: "VALIDATED",
              current_generation: params[13],
              last_probe_at: null,
              last_probe_status: null,
              last_probe_summary: {},
              last_backend_health_at: null,
              last_backend_health_status: null,
              last_backend_health_summary: {},
            };
            return { rowCount: 1, rows: [state.app] };
          }
          if (sql.startsWith("UPDATE applications")) {
            assert.match(sql, /last_probe_summary = '\{\}'::jsonb/);
            assert.match(sql, /last_backend_health_summary = '\{\}'::jsonb/);
            state.app = {
              ...state.app,
              status: params[1],
              current_generation: params[2],
              last_probe_at: null,
              last_probe_status: null,
              last_probe_summary: {},
              last_backend_health_at: null,
              last_backend_health_status: null,
              last_backend_health_summary: {},
            };
            return { rowCount: 1, rows: [state.app] };
          }
          if (sql.startsWith("INSERT INTO application_generations")) {
            state.generations.push({
              application_id: params[0],
              generation: params[1],
              desired_state: params[2],
              status: params[3],
            });
            return { rowCount: 1, rows: [] };
          }
          if (sql.includes("FROM certificate_versions")) {
            return { rowCount: 0, rows: [] };
          }
          if (sql.includes("FROM certificate_requests")) {
            const rows = state.certificateRequests
              .filter((request) => request.application_id === params[0])
              .filter((request) => Number(request.application_generation) === Number(params[1]))
              .filter((request) => request.profile_id === "gateway-server")
              .filter((request) => request.identity_type === "dns")
              .filter((request) => request.identity_id === params[2])
              .filter((request) => ["REQUESTED", "ISSUING", "FAILED"].includes(request.status));
            return { rowCount: rows.length, rows: rows.slice(0, 1) };
          }
          if (sql.startsWith("UPDATE certificate_requests")) {
            const request = state.certificateRequests.find((entry) => entry.id === params[0]);
            if (request) {
              request.status = "REQUESTED";
              request.failure_code = null;
              request.failure_reason = null;
            }
            return request ? { rowCount: 1, rows: [request] } : { rowCount: 0, rows: [] };
          }
          if (sql.startsWith("INSERT INTO certificate_requests")) {
            const existing = state.certificateRequests.find((request) => request.idempotency_key === params[5]);
            if (existing) {
              if (existing.status === "FAILED") {
                existing.status = "REQUESTED";
                existing.failure_code = null;
                existing.failure_reason = null;
              }
              return { rowCount: 1, rows: [existing] };
            }
            const row = {
              id: `certificate-request-${state.certificateRequests.length + 1}`,
              application_id: params[0],
              application_generation: params[1],
              profile_id: "gateway-server",
              identity_type: "dns",
              identity_id: params[2],
              subject: params[2],
              sans: params[3],
              status: "REQUESTED",
              correlation_id: params[4],
              idempotency_key: params[5],
              created_at: "2026-08-06T00:00:00.000Z",
              updated_at: "2026-08-06T00:00:00.000Z",
            };
            state.certificateRequests.push(row);
            return { rowCount: 1, rows: [row] };
          }
          if (sql.includes("FROM outbox_events")) {
            const active = state.outbox.filter((event) => (
              event.topic === "certificate.requested" &&
              event.aggregate_id === params[0] &&
              ["PENDING", "PROCESSING", "FAILED_RETRYABLE"].includes(event.status ?? "PENDING")
            ));
            return { rowCount: active.length, rows: active };
          }
          if (sql.startsWith("INSERT INTO outbox_events")) {
            const literalCertificateRequest = sql.includes("'certificate.requested'");
            state.outbox.push({
              topic: literalCertificateRequest ? "certificate.requested" : params[0],
              aggregate_id: literalCertificateRequest ? params[0] : params[1],
              payload: literalCertificateRequest ? params[1] : params[2],
              status: "PENDING",
            });
            return { rowCount: 1, rows: [] };
          }
          if (sql.startsWith("INSERT INTO audit_events")) {
            const certificateReconcile = sql.includes("certificate.reconcile_requested");
            state.audits.push({
              action: certificateReconcile ? "certificate.reconcile_requested" : params[0],
              actor: certificateReconcile ? params[0] : params[1],
              correlation_id: certificateReconcile ? params[1] : params[2],
              application_id: certificateReconcile ? params[2] : params[3],
              details: certificateReconcile ? params[3] : params[4],
            });
            return { rowCount: 1, rows: [] };
          }
          if (sql.startsWith("INSERT INTO idempotency_keys")) {
            state.idempotency.set(params[0], {
              request_hash: params[1],
              response_body: params[2],
              status_code: params[3] ?? 201,
            });
            return { rowCount: 1, rows: [] };
          }
          throw new Error(`unexpected lifecycle query: ${sql}`);
        },
        release: () => {},
      };
    },
  };
}

function createBackendHealthFakePool() {
  const state = {
    app: {
      ...referenceApp,
      name: "HexDNS",
      environment: "lab",
      site: "lab",
      status: "VALIDATED",
      backend_identity: "192.168.1.101",
      backend_url: "http://192.168.1.101:5173/",
      backend_scheme: "http",
      backend_host: "192.168.1.101",
      backend_port: 5173,
      backend_transport_mode: "HTTP_LEGACY",
      health_check_path: "/",
      backend_isolation_mode: "disabled",
      created_at: "2026-08-06T00:00:00.000Z",
      updated_at: "2026-08-06T00:00:00.000Z",
    },
    events: [],
    audits: [],
  };
  return {
    get app() {
      return state.app;
    },
    get events() {
      return state.events;
    },
    get audits() {
      return state.audits;
    },
    async connect() {
      return {
        query: async (sql, params = []) => {
          if (["BEGIN", "COMMIT", "ROLLBACK"].includes(sql)) {
            return { rowCount: 0, rows: [] };
          }
          if (sql.startsWith("SELECT * FROM applications WHERE id = $1")) {
            return state.app.id === params[0] ? { rowCount: 1, rows: [state.app] } : { rowCount: 0, rows: [] };
          }
          if (sql.startsWith("INSERT INTO application_activation_events")) {
            state.events.push({
              application_id: params[0],
              generation: params[1],
              status: params[2],
              evidence: params[3],
              correlation_id: params[4],
              event_type: "backend_health_check",
            });
            return { rowCount: 1, rows: [] };
          }
          if (sql.startsWith("UPDATE applications")) {
            const nextStatus = params[1] === "FAIL"
              ? (
                  [
                    "DNS_OBSERVED",
                    "ACTIVE",
                    "FAILED",
                    "WAITING_HEXDNS_APPROVAL",
                    "WAITING_HEXDNS_AGENT",
                    "WAITING_AUTHORITATIVE_VERIFICATION",
                  ].includes(state.app.status)
                    ? state.app.status
                    : "BACKEND_UNREACHABLE"
                )
              : state.app.status === "BACKEND_UNREACHABLE" ? "VALIDATED" : state.app.status;
            state.app = {
              ...state.app,
              status: nextStatus,
              last_backend_health_at: "2026-08-08T00:00:00.000Z",
              last_backend_health_status: params[1],
              last_backend_health_summary: params[2],
            };
            return { rowCount: 1, rows: [] };
          }
          if (sql.startsWith("INSERT INTO audit_events")) {
            state.audits.push({
              action: "application.backend_health_checked",
              actor: params[0],
              correlation_id: params[1],
              application_id: params[2],
              details: params[3],
            });
            return { rowCount: 1, rows: [] };
          }
          throw new Error(`unexpected backend health query: ${sql}`);
        },
        release: () => {},
      };
    },
  };
}

function createCertificatePersistenceFakeClient() {
  const state = {
    certificateRequests: [],
    certificateVersions: [],
    renewalJobs: [],
    activationEvents: [],
    generationDesiredState: {},
    applicationStatus: "VALIDATED",
  };
  const client = {
    get activationEvents() {
      return state.activationEvents;
    },
    get certificateRequests() {
      return state.certificateRequests;
    },
    get generationDesiredState() {
      return state.generationDesiredState;
    },
    get applicationStatus() {
      return state.applicationStatus;
    },
    async query(sql, params = []) {
      if (sql.startsWith("UPDATE certificate_requests")) {
        state.certificateRequests.push({
          id: params[0],
          status: "ISSUED",
          key_reference: params[1],
        });
        return { rowCount: 1, rows: [] };
      }
      if (sql.startsWith("INSERT INTO certificate_versions")) {
        const row = {
          id: "cert-version-1",
          request_id: params[0],
          application_id: params[1],
          application_generation: params[2],
          profile_id: params[3],
          identity_type: "dns",
          identity_id: params[4],
          issuer_id: params[5],
          serial_number: params[6],
          fingerprint: params[7],
          subject: params[8],
          sans: params[9],
          not_before: params[10],
          not_after: params[11],
          status: "ISSUED",
          key_reference: params[12],
          trust_bundle_version: params[13],
          certificate_pem_path: params[14],
          chain_pem_path: params[15],
          issued_at: params[16],
          correlation_id: params[17],
        };
        state.certificateVersions.push(row);
        return { rowCount: 1, rows: [row] };
      }
      if (sql.startsWith("INSERT INTO certificate_renewal_jobs")) {
        state.renewalJobs.push({
          certificate_id: params[0],
          application_id: params[1],
          due_at: params[2],
          jitter_seconds: params[3],
        });
        return { rowCount: 1, rows: [] };
      }
      if (sql.startsWith("INSERT INTO application_activation_events")) {
        state.activationEvents.push({
          application_id: params[0],
          generation: params[1],
          event_type: "certificate_issued",
          status: "CERTIFICATE_ISSUED",
          evidence: params[2],
          correlation_id: params[3],
        });
        return { rowCount: 1, rows: [] };
      }
      if (sql.startsWith("UPDATE application_generations")) {
        state.generationDesiredState = {
          ...state.generationDesiredState,
          ...params[2],
        };
        return { rowCount: 1, rows: [] };
      }
      if (sql.startsWith("UPDATE applications")) {
        state.applicationStatus = "CERTIFICATE_ISSUED";
        return { rowCount: 1, rows: [] };
      }
      throw new Error(`unexpected certificate persistence query: ${sql}`);
    },
  };
  return client;
}

function createRegistrationFakePool() {
  const state = {
    applications: [],
    generations: [],
    outbox: [],
    certificateRequests: [],
    idempotency: new Map(),
    audits: [],
    restoreGuard: {
      restore_required: false,
      backup_id: null,
      reconciled_checkpoint_digest: null,
    },
  };
  return {
    get applications() {
      return state.applications;
    },
    get generations() {
      return state.generations;
    },
    get outbox() {
      return state.outbox;
    },
    get audits() {
      return state.audits;
    },
    get certificateRequests() {
      return state.certificateRequests;
    },
    get idempotency() {
      return state.idempotency;
    },
    async query(sql, params = []) {
      if (sql.startsWith("SELECT * FROM applications WHERE id = $1")) {
        const row = state.applications.find((app) => app.id === params[0]);
        return row ? { rowCount: 1, rows: [row] } : { rowCount: 0, rows: [] };
      }
      if (sql.startsWith("UPDATE restore_sessions")) {
        return { rowCount: 0, rows: [] };
      }
      if (sql.includes("FROM restore_guard")) {
        return { rowCount: 1, rows: [state.restoreGuard] };
      }
      if (sql.includes("FROM restore_sessions session")) {
        return { rowCount: 0, rows: [] };
      }
      if (sql.startsWith("INSERT INTO audit_events")) {
        state.audits.push({
          action: sql.includes("application.idempotency_conflict")
            ? "application.idempotency_conflict"
            : sql.includes("application.mutation_denied")
              ? "application.mutation_denied"
              : sql.includes("certificate.requested")
                ? "certificate.requested"
                : "application.registered",
          actor: params[0],
          correlation_id: params[1],
          application_id: params[2],
          details: params[3],
        });
        return { rowCount: 1, rows: [] };
      }
      return { rowCount: 0, rows: [] };
    },
    async connect() {
      return {
        query: async (sql, params = []) => {
          if (["BEGIN", "COMMIT", "ROLLBACK"].includes(sql)) {
            return { rowCount: 0, rows: [] };
          }
          if (sql.startsWith("SELECT pg_advisory_xact_lock")) {
            return { rowCount: 1, rows: [] };
          }
          if (sql.startsWith("SELECT request_hash, response_body, status_code FROM idempotency_keys")) {
            const row = state.idempotency.get(params[0]);
            return row ? { rowCount: 1, rows: [row] } : { rowCount: 0, rows: [] };
          }
          if (sql.startsWith("INSERT INTO applications")) {
            const existing = state.applications.find((app) => app.domain === params[0]);
            if (existing) {
              const error = new Error("duplicate domain");
              error.code = "23505";
              throw error;
            }
            const row = {
              id: "11111111-1111-4111-8111-111111111111",
              domain: params[0],
              name: params[1],
              environment: params[2],
              site: params[3],
              gateway_cluster: params[4],
              backend_identity: params[5],
              backend_url: params[6],
              backend_scheme: params[7],
              backend_host: params[8],
              backend_port: params[9],
              backend_transport_mode: params[10],
              health_check_path: params[11],
              backend_isolation_mode: params[12],
              status: "VALIDATED",
              current_generation: 1,
              created_at: "2026-08-06T00:00:00.000Z",
              updated_at: "2026-08-06T00:00:00.000Z",
            };
            state.applications.push(row);
            return { rowCount: 1, rows: [row] };
          }
          if (sql.startsWith("INSERT INTO application_generations")) {
            state.generations.push({
              application_id: params[0],
              generation: 1,
              desired_state: params[1],
              status: "VALIDATED",
            });
            return { rowCount: 1, rows: [] };
          }
          if (sql.startsWith("INSERT INTO outbox_events")) {
            const isCertificateRequest = sql.includes("'certificate.requested'");
            state.outbox.push({
              topic: isCertificateRequest ? "certificate.requested" : "application.registered",
              aggregate_id: params[0],
              payload: params[1],
            });
            return { rowCount: 1, rows: [] };
          }
          if (sql.startsWith("INSERT INTO certificate_requests")) {
            const manualCertificateRequest = sql.includes("VALUES ($1, $2, $3, 'dns'");
            const requestId = `22222222-2222-4222-8222-${String(state.certificateRequests.length + 1).padStart(12, "2")}`;
            const row = {
              id: requestId,
              application_id: params[0],
              application_generation: manualCertificateRequest ? params[1] : 1,
              profile_id: manualCertificateRequest ? params[2] : "gateway-server",
              identity_type: "dns",
              identity_id: manualCertificateRequest ? params[3] : params[1],
              subject: manualCertificateRequest ? params[4] : params[1],
              sans: manualCertificateRequest ? params[5] : params[2],
              status: "REQUESTED",
              correlation_id: manualCertificateRequest ? params[6] : params[3],
              idempotency_key: manualCertificateRequest ? params[7] : `${params[3]}:auto-certificate`,
              created_at: "2026-08-06T00:00:00.000Z",
              updated_at: "2026-08-06T00:00:00.000Z",
            };
            state.certificateRequests.push(row);
            return { rowCount: 1, rows: [row] };
          }
          if (sql.startsWith("INSERT INTO audit_events")) {
            state.audits.push({
              action: sql.includes("application.idempotency_conflict")
                ? "application.idempotency_conflict"
                : sql.includes("application.mutation_denied")
                  ? "application.mutation_denied"
                  : sql.includes("certificate.requested")
                    ? "certificate.requested"
                    : "application.registered",
              actor: params[0],
              correlation_id: params[1],
              application_id: params[2],
              details: params[3],
            });
            return { rowCount: 1, rows: [] };
          }
          if (sql.startsWith("INSERT INTO idempotency_keys")) {
            state.idempotency.set(params[0], {
              request_hash: params[1],
              response_body: params[2],
              status_code: params[3] ?? 201,
            });
            return { rowCount: 1, rows: [] };
          }
          throw new Error(`unexpected registration query: ${sql}`);
        },
        release: () => {},
      };
    },
  };
}

function createMutationDeniedAuditPool({ failAudit = false } = {}) {
  const state = {
    audits: [],
    async query(sql, params = []) {
      if (sql.startsWith("INSERT INTO audit_events")) {
        if (failAudit) {
          throw new Error("fixture mutation-denied audit insert failed");
        }
        state.audits.push({
          action: sql.includes("application.idempotency_conflict")
            ? "application.idempotency_conflict"
            : "application.mutation_denied",
          actor: params[0],
          correlation_id: params[1],
          application_id: params[2],
          details: params[3],
        });
        return { rowCount: 1, rows: [] };
      }
      throw new Error(`unexpected mutation-denied audit query: ${sql}`);
    },
  };
  return state;
}

function trustedManualDnsObserver(observation = {}) {
  return async (context) => ({
    ok: true,
    observation: {
      fqdn: context.fqdn,
      record_type: context.record_type,
      values: context.expected_values,
      authoritative: true,
      source: "fixture_authoritative_resolver",
      resolver_id: "resolver-fixture",
      observed_at: "2026-08-06T00:00:00.000Z",
      evidence_digest: "a".repeat(64),
      ...observation,
    },
  });
}

function createManualDnsFakePool() {
  const state = {
    app: { ...referenceApp, status: "VALIDATED", last_probe_summary: {} },
    generation: { application_id: referenceApp.id, generation: referenceApp.current_generation, status: "VALIDATED" },
    events: [],
    audits: [],
    outbox: [],
    xdsNodes: [],
    xdsResources: [],
    idempotency: new Map(),
    restoreGuard: {
      restore_required: false,
      backup_id: null,
      reconciled_checkpoint_digest: null,
    },
    restoreSessions: [],
  };

  return {
    get app() {
      return state.app;
    },
    get generation() {
      return state.generation;
    },
    get events() {
      return state.events;
    },
    get audits() {
      return state.audits;
    },
    get outbox() {
      return state.outbox;
    },
    get xdsNodes() {
      return state.xdsNodes;
    },
    get xdsResources() {
      return state.xdsResources;
    },
    setRestorePending({ checkpoint_digest, application_pending, control_plane_pending }) {
      state.restoreGuard = {
        restore_required: true,
        backup_id: "restore-test-generation-4",
        reconciled_checkpoint_digest: checkpoint_digest,
      };
      state.restoreSessions = [{
        checkpoint_digest,
        application_pending,
        control_plane_pending,
      }];
    },
    async query(sql, params = []) {
      if (sql.startsWith("UPDATE restore_sessions")) {
        state.restoreSessions = state.restoreSessions.filter(
          (session) => session.application_pending || session.control_plane_pending,
        );
        return { rowCount: 0, rows: [] };
      }
      if (sql.includes("FROM restore_guard")) {
        return { rowCount: 1, rows: [state.restoreGuard] };
      }
      if (sql.includes("FROM restore_sessions session")) {
        return { rowCount: state.restoreSessions.length, rows: state.restoreSessions };
      }
      if (sql.startsWith("UPDATE restore_guard")) {
        state.restoreGuard.restore_required = false;
        return { rowCount: 1, rows: [] };
      }
      if (sql.includes("SELECT * FROM applications WHERE id = $1")) {
        return params[0] === state.app.id ? { rowCount: 1, rows: [state.app] } : { rowCount: 0, rows: [] };
      }
      if (sql.includes("SELECT *") && sql.includes("FROM applications") && sql.includes("ORDER BY created_at DESC")) {
        return { rowCount: 1, rows: [state.app] };
      }
      if (sql.includes("SELECT gateway_cluster") && sql.includes("GROUP BY gateway_cluster")) {
        return {
          rowCount: 1,
          rows: [{
            gateway_cluster: state.app.gateway_cluster,
            application_count: 1,
            active_application_count: state.app.status === "ACTIVE" ? 1 : 0,
            unhealthy_backend_count: state.app.last_backend_health_status === "FAIL" ? 1 : 0,
            failed_probe_count: state.app.last_probe_status === "FAIL" ? 1 : 0,
          }],
        };
      }
      if (sql.includes("gateway_cluster, status") && sql.includes("ORDER BY gateway_cluster, domain")) {
        return { rowCount: 1, rows: [state.app] };
      }
      if (sql.includes("SELECT id FROM applications ORDER BY created_at DESC")) {
        return { rowCount: 1, rows: [{ id: state.app.id }] };
      }
      if (sql.includes("FROM xds_sds_node_state")) {
        return { rowCount: state.xdsNodes.length, rows: state.xdsNodes };
      }
      if (sql.includes("FROM xds_sds_resource_state")) {
        return { rowCount: state.xdsResources.length, rows: state.xdsResources };
      }
      if (sql.includes("(SELECT count(*)::int FROM applications) AS applications")) {
        return {
          rowCount: 1,
          rows: [{
            applications: 1,
            certificate_requests: 0,
            certificate_versions: 0,
            activation_events: state.events.length,
            outbox_pending: 0,
            outbox_processed: 0,
            audit_events: state.audits.length,
          }],
        };
      }
      if (sql.includes("FROM audit_events") && sql.includes("WHERE created_at")) {
        const rows = state.audits.filter((event) => timestampInRange(event.created_at, params[0], params[1]));
        return { rowCount: rows.length, rows: rows.slice(0, params[2]) };
      }
      if (sql.includes("FROM bff_session_events") && sql.includes("WHERE created_at")) {
        return { rowCount: 0, rows: [] };
      }
      if (sql.includes("FROM certificate_requests")) {
        return { rowCount: 0, rows: [] };
      }
      if (sql.includes("FROM application_activation_events")) {
        const applicationIds = Array.isArray(params[0]) ? params[0] : [params[0]];
        const rows = state.events.filter((event) => applicationIds.includes(event.application_id));
        if (sql.includes("event_type = 'manual_dns_request'")) {
          return { rowCount: rows.length, rows: rows.filter((event) => event.event_type === "manual_dns_request").slice(-1) };
        }
        if (sql.includes("event_type = 'hexdns_application_record_request'")) {
          const requestRows = rows.filter((event) => event.event_type === "hexdns_application_record_request");
          return { rowCount: requestRows.length, rows: requestRows.slice(-1) };
        }
        return { rowCount: rows.length, rows };
      }
      if (sql.startsWith("INSERT INTO audit_events")) {
        state.audits.push({
          action: sql.includes("application.idempotency_conflict")
            ? "application.idempotency_conflict"
            : "application.mutation_denied",
          actor: params[0],
          correlation_id: params[1],
          application_id: params[2],
          details: params[3],
        });
        return { rowCount: 1, rows: [] };
      }
      return { rowCount: 0, rows: [] };
    },
    async connect() {
      return {
        query: async (sql, params = []) => {
          if (sql.startsWith("INSERT INTO application_activation_events")) {
            state.events.push({
              id: `event-${state.events.length + 1}`,
              application_id: params[0],
              generation: params[1],
              event_type: sql.includes("'hexdns_application_record_request'")
                ? "hexdns_application_record_request"
                : sql.includes("'hexdns_application_record_observation'")
                  ? "hexdns_application_record_observation"
                  : sql.includes("'manual_dns_request'")
                    ? "manual_dns_request"
                    : "manual_dns_observation",
              status: params[2],
              evidence: params[3],
              correlation_id: params[4],
              created_at: new Date().toISOString(),
            });
          } else if (sql.startsWith("UPDATE applications")) {
            state.app.status = preservesCurrentStatus(sql, params, state.app.status)
              ? state.app.status
              : params[1];
          } else if (sql.startsWith("UPDATE application_generations")) {
            state.generation.status = preservesCurrentStatus(sql, params, state.generation.status)
              ? state.generation.status
              : params[2];
          } else if (sql.startsWith("INSERT INTO outbox_events")) {
            state.outbox.push({
              id: `outbox-${state.outbox.length + 1}`,
              topic: "hexdns.application_record.reconcile",
              aggregate_type: "application",
              aggregate_id: params[0],
              payload: params[1],
            });
          } else if (sql.startsWith("INSERT INTO audit_events")) {
            state.audits.push({
              action: sql.includes("application.idempotency_conflict")
                ? "application.idempotency_conflict"
                  : sql.includes("application.mutation_denied")
                    ? "application.mutation_denied"
                    : sql.includes("hexdns_application_record_requested")
                      ? "application.hexdns_application_record_requested"
                      : sql.includes("hexdns_application_record_failed")
                        ? "application.hexdns_application_record_failed"
                        : sql.includes("hexdns_application_record_reconciled")
                          ? "application.hexdns_application_record_reconciled"
                          : sql.includes("manual_dns_observed")
                            ? "application.manual_dns_observed"
                            : "application.manual_dns_requested",
              actor: params[0],
              correlation_id: params[1],
              application_id: params[2],
              details: params[3],
            });
          } else if (sql.includes("FROM application_activation_events")) {
            const rows = state.events
              .filter((event) => event.application_id === params[0] &&
                Number(event.generation) === Number(params[1]) &&
                event.event_type === "hexdns_application_record_observation")
              .slice(-1);
            return { rowCount: rows.length, rows };
          } else if (sql.startsWith("SELECT request_hash, response_body, status_code FROM idempotency_keys")) {
            const row = state.idempotency.get(params[0]);
            return row ? { rowCount: 1, rows: [row] } : { rowCount: 0, rows: [] };
          } else if (sql.startsWith("INSERT INTO idempotency_keys")) {
            state.idempotency.set(params[0], {
              request_hash: params[1],
              response_body: params[2],
              status_code: sql.includes(", 202)") ? 202 : params[3],
            });
          }
          return { rowCount: 0, rows: [] };
        },
        release: () => {},
      };
    },
  };
}

function timestampInRange(value, since, until) {
  const time = new Date(value).getTime();
  return Number.isFinite(time) && time >= new Date(since).getTime() && time <= new Date(until).getTime();
}

function createWorkerHandlerContext() {
  const sideEffects = [];
  return {
    sideEffects,
    async runSideEffectOnce(effectKey, callback) {
      const entry = { effectKey };
      sideEffects.push(entry);
      const value = await callback({ idempotencyKey: `${effectKey}:test` });
      entry.value = value;
      return { ok: true, skipped: false, effectKey, value };
    },
  };
}

function createMockApplicationRecordsClient(overrides = {}) {
  const calls = {
    capabilities: 0,
    requests: [],
    changes: [],
    observedStates: [],
    authoritativeVerifications: [],
  };
  const resultFor = (operation, changeId = "change-0001") => ({
    requestId: overrides.requestId ?? "request-0001",
    changeId,
    deliveryStatus: overrides.deliveryStatus ?? "desired_state_recorded",
    agentStatus: overrides.agentStatus ?? "pending_agent_delivery",
    appliedStatus: overrides.appliedStatus ?? "not_applied",
    authoritativeVerification: overrides.authoritativeVerification ?? "not_observed",
    convergenceState: overrides.convergenceState ?? "not_observed",
    failureCode: overrides.failureCode ?? null,
    retryable: overrides.retryable === true,
    containsLiveHexDnsEvidence: overrides.containsLiveHexDnsEvidence === true,
    requestAcceptedIsLiveProof: false,
    genericRecordCrudSubstituteAllowed: false,
    operation,
  });
  return {
    enabled: true,
    calls,
    async GetCapabilities() {
      calls.capabilities += 1;
      return {
        product: "HexDNS",
        contractVersion: "hexdns-hexshield-application-record-v1",
        applicationRecord: {
          completeRRSetRequired: true,
          approvedGatewayVIPRequired: true,
          broadZoneAdministration: false,
        },
      };
    },
    async RequestApplicationRecord(request) {
      calls.requests.push(request);
      if (overrides.requestError) {
        throw overrides.requestError;
      }
      return {
        requestId: request.idempotencyKey,
        changeId: overrides.changeId ?? "change-0001",
        deliveryStatus: "desired_state_recorded",
        agentStatus: overrides.requestAgentStatus ?? overrides.agentStatus ?? "pending_agent_delivery",
        appliedStatus: overrides.requestAppliedStatus ?? "not_applied",
        authoritativeVerification: overrides.requestAuthoritativeVerification ?? overrides.authoritativeVerification ?? "not_observed",
        convergenceState: overrides.requestConvergenceState ?? "not_observed",
        failureCode: overrides.requestFailureCode ?? overrides.failureCode ?? null,
        retryable: overrides.requestRetryable === true,
        containsLiveHexDnsEvidence: overrides.requestContainsLiveHexDnsEvidence === true,
        requestAcceptedIsLiveProof: false,
        genericRecordCrudSubstituteAllowed: false,
      };
    },
    async GetApplicationRecordChange(changeId, filters) {
      calls.changes.push({ changeId, filters });
      return resultFor("GetApplicationRecordChange", changeId);
    },
    async GetApplicationRecordObservedState(changeId, filters) {
      calls.observedStates.push({ changeId, filters });
      return resultFor("GetApplicationRecordObservedState", changeId);
    },
    async GetAuthoritativeVerification(changeId, filters) {
      calls.authoritativeVerifications.push({ changeId, filters });
      return resultFor("GetAuthoritativeVerification", changeId);
    },
  };
}

function jsonResponse(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get(name) {
        return String(name).toLowerCase() === "content-type" ? "application/json" : undefined;
      },
    },
    async json() {
      return body;
    },
    async text() {
      return JSON.stringify(body);
    },
  };
}

function preservesCurrentStatus(sql, params, status) {
  void sql;
  return params.some((param) => Array.isArray(param) && param.includes(status));
}

function httpJson(port, method, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = body ? Buffer.from(JSON.stringify(body)) : undefined;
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
      resolve({ statusCode: response.statusCode, body: JSON.parse(Buffer.concat(chunks).toString("utf8")) });
    });
    request.on("error", reject);
    if (payload) {
      request.write(payload);
    }
    request.end();
  });
}

function httpText(port, path) {
  return new Promise((resolve, reject) => {
    const request = http.request({
      method: "GET",
      hostname: "127.0.0.1",
      port,
      path,
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      resolve({ statusCode: response.statusCode, headers: response.headers, body: Buffer.concat(chunks).toString("utf8") });
    });
    request.on("error", reject);
    request.end();
  });
}

function httpFormText(port, method, path, fields, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(new URLSearchParams(fields).toString());
    const request = http.request({
      method,
      hostname: "127.0.0.1",
      port,
      path,
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "content-length": payload.length,
        ...headers,
      },
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      resolve({ statusCode: response.statusCode, headers: response.headers, body: Buffer.concat(chunks).toString("utf8") });
    });
    request.on("error", reject);
    request.end(payload);
  });
}
