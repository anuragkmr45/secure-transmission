import test from "node:test";
import assert from "node:assert/strict";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

import {
  buildActivationSagaEvent,
  evaluateActivationSagaRecovery,
} from "../internal/control-plane/activation.js";
import {
  buildRenewalRequest,
  buildCertificateRevocationPlan,
  buildTrustBundleTransitionPlan,
  computeRenewalSchedule,
  deterministicJitterSeconds,
  evaluateCertificateActivationGate,
  evaluateTrustBundleTransitionGate,
  processRenewedCertificateGatewayAckEvent,
  processRenewedCertificateDeploymentEvent,
  processRenewalIssuanceEvent,
  processRenewalSchedulerOnce,
  selectDueRenewalJobs,
  validateRenewalEventPayload,
} from "../internal/control-plane/certificate-lifecycle.js";
import {
  SDS_SECRET_NAME,
  createSdsState,
  processSecretDiscoveryRequest,
  rotateRenewedCertificateFromControlRequest,
  rotateSdsSecretFromCertificateVersion,
} from "../services/sds/server.js";
import {
  createProbeRunClientFromEnv,
  createSdsRenewalDeploymentClientFromEnv,
  createWorkerHandlers,
  runWorkerLoop,
  runWorkerOnce,
} from "../services/worker/worker.js";

test("CP5 renewal schedule uses deterministic jitter before expiry", () => {
  const first = computeRenewalSchedule({
    id: "cert-001",
    not_after: "2026-09-01T00:00:00.000Z",
  });
  const second = computeRenewalSchedule({
    id: "cert-001",
    not_after: "2026-09-01T00:00:00.000Z",
  });

  assert.equal(first.ok, true);
  assert.equal(first.jitter_seconds, second.jitter_seconds);
  assert.equal(first.jitter_seconds, deterministicJitterSeconds("cert-001"));
  assert.ok(new Date(first.due_at) < new Date("2026-08-02T00:00:00.000Z"));
  assert.equal(first.renew_before_days, 30);
});

test("CP5 renewal selector enforces due time duplicate prevention and rate limit", () => {
  const result = selectDueRenewalJobs([
    renewalJob("job-1", "cert-1", "2026-07-24T00:00:00.000Z", { scope: "step-ca-a" }),
    renewalJob("job-duplicate", "cert-1", "2026-07-24T00:01:00.000Z", { scope: "step-ca-a" }),
    renewalJob("job-rate-limited", "cert-2", "2026-07-24T00:02:00.000Z", { scope: "step-ca-a" }),
    renewalJob("job-future", "cert-3", "2026-07-25T00:00:00.000Z", { scope: "step-ca-b" }),
  ], {
    now: "2026-07-24T01:00:00.000Z",
    rateLimitPerScope: 1,
  });

  assert.equal(result.ok, true);
  assert.equal(result.selected_count, 1);
  assert.equal(result.selected[0].id, "job-1");
  assert.equal(result.raw_private_key_returned, false);
  assert.equal(result.skipped.find((job) => job.id === "job-duplicate").reason, "DUPLICATE_CERTIFICATE_JOB");
  assert.equal(result.skipped.find((job) => job.id === "job-rate-limited").reason, "RATE_LIMITED");
  assert.equal(result.skipped.find((job) => job.id === "job-future").reason, "NOT_DUE");
});

test("CP5 renewal selector prioritizes expired emergency replacement", () => {
  const result = selectDueRenewalJobs([
    renewalJob("job-normal", "cert-normal", "2026-07-24T00:00:00.000Z"),
    renewalJob("job-expired", "cert-expired", "2026-07-25T00:00:00.000Z", { expired: true }),
  ], {
    now: "2026-07-24T01:00:00.000Z",
    limit: 1,
  });

  assert.equal(result.selected_count, 1);
  assert.equal(result.selected[0].id, "job-expired");
  assert.equal(result.selected[0].emergency_replacement, true);
});

test("CP5 renewal request shapes safe new-key overlap work", () => {
  const request = buildRenewalRequest({
    job: renewalJob("job-1", "cert-1", "2026-07-24T00:00:00.000Z"),
    certificate: {
      id: "cert-1",
      application_id: "app-1",
      application_generation: 7,
      profile_id: "gateway-server",
      identity_type: "dns",
      identity_id: "app.hexshield.test",
      subject: "app.hexshield.test",
      sans: ["app.hexshield.test"],
      not_after: "2026-09-01T00:00:00.000Z",
      serial_number: "serial-001",
      fingerprint: "fingerprint-001",
      key_reference: "development-protected-filesystem:/redacted/key",
    },
  });

  assert.equal(request.ok, true);
  assert.equal(request.topic, "certificate.renewal.requested");
  assert.equal(request.payload.force_new_private_key, true);
  assert.equal(request.payload.overlap_required, true);
  assert.equal(request.payload.correlation_id, "cert-renewal:job-1");
  assert.equal(request.evidence.raw_private_key_returned, false);
  assert.equal(request.evidence.previous_key_reference_returned, false);
  assert.doesNotMatch(JSON.stringify(request), /development-protected-filesystem:\/redacted\/key|PRIVATE KEY|Authorization|Bearer|client_secret/i);
});

test("CP5 renewal scheduler enqueues safe idempotent worker requests", async () => {
  const pool = createRenewalFakePool([
    {
      ...renewalJob("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "2026-07-24T00:00:00.000Z"),
      application_generation: 3,
      profile_id: "gateway-server",
      identity_type: "dns",
      identity_id: "app.hexshield.test",
      subject: "app.hexshield.test",
      sans: ["app.hexshield.test"],
      not_after: "2026-09-01T00:00:00.000Z",
      serial_number: "serial-001",
      fingerprint: "fingerprint-001",
    },
  ]);

  const result = await processRenewalSchedulerOnce(pool, { now: "2026-07-24T01:00:00.000Z" });
  assert.equal(result.ok, true);
  assert.equal(result.selected_count, 1);
  assert.equal(pool.outbox.length, 1);
  assert.equal(pool.outbox[0].topic, "certificate.renewal.requested");
  assert.equal(pool.outbox[0].payload.force_new_private_key, true);
  assert.equal(pool.outbox[0].payload.overlap_required, true);
  assert.equal(pool.updates[0].status, "REQUESTED");
  assert.equal(pool.audits[0].details.raw_private_key_returned, false);
  assert.doesNotMatch(JSON.stringify(pool), /PRIVATE KEY|Authorization|Bearer|client_secret|raw_dns01/i);
});

test("CP5 renewal issuance event creates idempotent request and completes job", async () => {
  const payload = renewalPayload();
  const pool = createRenewalIssuanceFakePool({ payload });
  const issuer = {
    calls: [],
    async issueRequest(_pool, requestId) {
      this.calls.push(requestId);
      return { ok: true, certificate: { id: "33333333-3333-4333-8333-333333333333" } };
    },
  };

  const result = await processRenewalIssuanceEvent(pool, { payload }, { issuer });
  assert.equal(result.ok, true);
  assert.equal(result.status, "COMPLETED");
  assert.equal(result.certificate_request_id, "44444444-4444-4444-8444-444444444444");
  assert.equal(result.new_certificate_id, "33333333-3333-4333-8333-333333333333");
  assert.equal(result.raw_private_key_returned, false);
  assert.deepEqual(issuer.calls, ["44444444-4444-4444-8444-444444444444"]);
  assert.equal(pool.requests.length, 1);
  assert.equal(pool.requests[0].status, "REQUESTED");
  assert.equal(pool.renewalStatuses.at(-1).status, "COMPLETED");
  assert.equal(pool.outbox.length, 1);
  assert.equal(pool.outbox[0].topic, "certificate.renewal.deployment_requested");
  assert.equal(pool.outbox[0].aggregate_id, "33333333-3333-4333-8333-333333333333");
  assert.equal(pool.outbox[0].payload.force_sds_rotation, true);
  assert.equal(pool.outbox[0].payload.require_gateway_ack, true);
  assert.equal(pool.outbox[0].payload.raw_private_key_returned, false);
  assert.equal(pool.outbox[0].payload.key_reference_returned, false);
  assert.equal(pool.audits.some((audit) => audit.action === "certificate.renewal_issued"), true);
  assert.doesNotMatch(JSON.stringify({ result, pool }), /PRIVATE KEY|previous-key-ref|Authorization|Bearer|client_secret/i);
});

test("CP5 renewed certificate deployment event pushes ISSUED material to SDS without leaking key references", async () => {
  const payload = {
    renewal_job_id: "11111111-1111-4111-8111-111111111111",
    previous_certificate_id: "22222222-2222-4222-8222-222222222222",
    new_certificate_id: "33333333-3333-4333-8333-333333333333",
    application_id: "app-1",
    application_generation: 3,
    correlation_id: "cert-renewal:11111111-1111-4111-8111-111111111111",
    require_gateway_ack: true,
  };
  const pool = createRenewedCertificateDeploymentFakePool({
    certificate: {
      id: payload.new_certificate_id,
      application_id: payload.application_id,
      application_generation: payload.application_generation,
      status: "ISSUED",
      serial_number: "renewed-serial-001",
      certificate_pem_path: "/var/lib/hexshield/pki/requests/renewed/gateway-server.crt",
      key_reference: "file:/var/lib/hexshield/pki/requests/renewed/gateway-server.key",
      chain_pem_path: "/var/lib/hexshield/pki/requests/renewed/gateway-server-chain.pem",
    },
    previousCertificate: {
      id: payload.previous_certificate_id,
      status: "ISSUED",
    },
  });
  const sdsClient = {
    calls: [],
    async rotateRenewedCertificate(certificate) {
      this.calls.push(certificate);
      return { statusCode: 202, body: { version: `gateway-a-sds-cert-${certificate.id}` } };
    },
  };

  const result = await processRenewedCertificateDeploymentEvent(pool, { payload }, { sdsClient });

  assert.equal(result.ok, true);
  assert.equal(result.statusCode, 202);
  assert.equal(result.certificate_id, payload.new_certificate_id);
  assert.equal(result.serial_number, "renewed-serial-001");
  assert.equal(result.sds_version, `gateway-a-sds-cert-${payload.new_certificate_id}`);
  assert.equal(result.raw_private_key_returned, false);
  assert.equal(result.key_reference_returned, false);
  assert.equal(sdsClient.calls.length, 1);
  assert.equal(sdsClient.calls[0].trust_bundle_path, null);
  assert.equal(pool.audits.length, 1);
  assert.equal(pool.audits[0].action, "certificate.renewal_deployment_requested");
  assert.equal(pool.audits[0].details.require_gateway_ack, true);
  assert.equal(pool.audits[0].details.raw_private_key_returned, false);
  assert.equal(pool.audits[0].details.key_reference_returned, false);
  assert.equal(pool.outbox.length, 1);
  assert.equal(pool.outbox[0].topic, "certificate.renewal.gateway_ack_reconcile_requested");
  assert.equal(pool.outbox[0].aggregate_id, payload.new_certificate_id);
  assert.equal(pool.outbox[0].payload.expected_sds_version, `gateway-a-sds-cert-${payload.new_certificate_id}`);
  assert.equal(pool.outbox[0].payload.request_accepted_is_active_proof, false);
  assert.equal(pool.outbox[0].payload.raw_private_key_returned, false);
  assert.equal(pool.outbox[0].payload.key_reference_returned, false);
  assert.doesNotMatch(JSON.stringify({ result, audits: pool.audits, outbox: pool.outbox }), /gateway-server\.key|PRIVATE KEY|Authorization|Bearer|client_secret/i);
});

test("CP5 renewed certificate deployment derives the per-application SDS secret from certificate identity", async () => {
  const payload = {
    renewal_job_id: "11111111-1111-4111-8111-111111111111",
    previous_certificate_id: "22222222-2222-4222-8222-222222222222",
    new_certificate_id: "33333333-3333-4333-8333-333333333333",
    application_id: "app-grafana",
    application_generation: 1,
    correlation_id: "cert-renewal:grafana",
    require_gateway_ack: true,
  };
  const pool = createRenewedCertificateDeploymentFakePool({
    certificate: {
      id: payload.new_certificate_id,
      application_id: payload.application_id,
      application_generation: payload.application_generation,
      status: "ISSUED",
      identity_id: "grafana.hexmon.internal",
      subject: "CN=grafana.hexmon.internal",
      serial_number: "renewed-grafana-serial-001",
      certificate_pem_path: "/var/lib/hexshield/pki/requests/grafana/gateway-server.crt",
      key_reference: "file:/var/lib/hexshield/pki/requests/grafana/gateway-server.key",
      trust_bundle_path: "/var/lib/hexshield/pki/trust/root_ca.crt",
    },
  });
  const sdsClient = {
    calls: [],
    async rotateRenewedCertificate(certificate, options) {
      this.calls.push({ certificate, options });
      return { statusCode: 202, body: { version: "gateway-a-sds-grafana-renewed-v2" } };
    },
  };

  const result = await processRenewedCertificateDeploymentEvent(pool, { payload }, { sdsClient });

  assert.equal(result.ok, true);
  assert.equal(sdsClient.calls[0].options.gatewaySecretName, "grafana.hexmon.internal/gateway-server");
  assert.equal(pool.outbox[0].payload.gateway_secret_name, "grafana.hexmon.internal/gateway-server");
  assert.equal(pool.outbox[0].payload.expected_sds_version, "gateway-a-sds-grafana-renewed-v2");
  assert.doesNotMatch(JSON.stringify({ result, outbox: pool.outbox }), /app\.hexshield\.test\/gateway-server/);
  assert.doesNotMatch(JSON.stringify({ result, outbox: pool.outbox }), /gateway-server\.key|PRIVATE KEY|Authorization|Bearer|client_secret/i);
});

test("CP5 renewed certificate deployment uses live runtime manifest paths when published", async () => {
  const previousArtifactRoot = process.env.HEXSHIELD_PKI_ARTIFACT_ROOT;
  const root = mkdtempSync(join(tmpdir(), "hexshield-cp5-live-"));
  process.env.HEXSHIELD_PKI_ARTIFACT_ROOT = root;
  try {
    const identity = "dns.hexmon.internal";
    const liveDir = join(root, "live", identity);
    const generationDir = join(liveDir, ".generations", "gateway-server-generation");
    await mkdir(liveDir, { recursive: true });
    await writeFile(join(liveDir, "gateway-server.current.json"), JSON.stringify({
      schema_version: 1,
      kind: "hexshield-runtime-artifact-manifest",
      identity,
      artifact_name: "gateway-server",
      certificate_path: join(generationDir, "gateway-server.crt"),
      key_path: join(generationDir, "gateway-server.key"),
      private_key_bytes_recorded: false,
    }));
    const payload = {
      new_certificate_id: "33333333-3333-4333-8333-333333333333",
      application_id: "app-live",
      application_generation: 1,
      correlation_id: "cert-live",
      require_gateway_ack: false,
    };
    const pool = createRenewedCertificateDeploymentFakePool({
      certificate: {
        id: payload.new_certificate_id,
        application_id: payload.application_id,
        application_generation: payload.application_generation,
        status: "ISSUED",
        identity_id: identity,
        subject: identity,
        serial_number: "live-serial-001",
        certificate_pem_path: "/var/lib/hexshield/pki/requests/stale/gateway-server.crt",
        key_reference: "file:/var/lib/hexshield/pki/requests/stale/gateway-server.key",
      },
    });
    const sdsClient = {
      calls: [],
      async rotateRenewedCertificate(certificate) {
        this.calls.push(certificate);
        return { statusCode: 202, body: { version: `gateway-a-sds-cert-${certificate.id}` } };
      },
    };

    await processRenewedCertificateDeploymentEvent(pool, { payload }, { sdsClient });

    assert.equal(sdsClient.calls[0].certificate_pem_path, join(generationDir, "gateway-server.crt"));
    assert.equal(sdsClient.calls[0].key_reference, `file:${join(generationDir, "gateway-server.key")}`);
    assert.equal(sdsClient.calls[0].trust_bundle_path, null);
    assert.doesNotMatch(JSON.stringify({ audits: pool.audits, outbox: pool.outbox }), /gateway-server\\.key|PRIVATE KEY|Authorization|Bearer|client_secret/i);
  } finally {
    if (previousArtifactRoot === undefined) {
      delete process.env.HEXSHIELD_PKI_ARTIFACT_ROOT;
    } else {
      process.env.HEXSHIELD_PKI_ARTIFACT_ROOT = previousArtifactRoot;
    }
    rmSync(root, { recursive: true, force: true });
  }
});

test("CP5 worker deploys initial onboarding certificate to SDS and triggers the independent probe after ACK", async () => {
  const certificate = {
    id: "55555555-5555-4555-8555-555555555555",
    request_id: "44444444-4444-4444-8444-444444444444",
    application_id: "app-hex-dns",
    application_generation: 1,
    status: "ISSUED",
    subject: "CN=dns.hexmon.internal",
    identity_id: "dns.hexmon.internal",
    serial_number: "initial-serial-001",
    certificate_pem_path: "/var/lib/hexshield/pki/requests/initial/gateway-server.crt",
    key_reference: "file:/var/lib/hexshield/pki/requests/initial/gateway-server.key",
    trust_bundle_path: "/var/lib/hexshield/pki/trust/root_ca.crt",
    correlation_id: "cert-initial:app-hex-dns",
  };
  const pool = createRenewedCertificateDeploymentFakePool({ certificate });
  const issuer = {
    calls: [],
    async issueRequest(_pool, requestId) {
      this.calls.push(requestId);
      return { ok: true, certificate };
    },
  };
  const sdsClient = {
    enabled: true,
    calls: [],
    async rotateRenewedCertificate(certificateVersion, options) {
      this.calls.push({ certificateVersion, options });
      return { statusCode: 202, body: { version: `gateway-a-sds-cert-${certificateVersion.id}` } };
    },
    async getSdsState() {
      return {
        statusCode: 200,
        body: {
          secrets: {
            "dns.hexmon.internal/gateway-server": {
              last_ack_version: `gateway-a-sds-cert-${certificate.id}`,
            },
          },
        },
      };
    },
  };
  const probeRunClient = {
    enabled: true,
    calls: [],
    async runApplicationProbe(target) {
      this.calls.push(target);
      return { statusCode: 202, body: { ok: true, activation_status: "ACTIVE" } };
    },
  };
  const handlers = createWorkerHandlers(pool, {
    certificateHandlersEnabled: true,
    issuer,
    sdsRenewalClient: sdsClient,
    probeRunClient,
  });
  const context = {
    calls: [],
    async runSideEffectOnce(key, fn) {
      this.calls.push(key);
      return { value: await fn({ idempotencyKey: key }) };
    },
  };

  await handlers["certificate.requested"]({
    aggregate_id: certificate.request_id,
    payload: {
      certificate_request_id: certificate.request_id,
      application_id: certificate.application_id,
      generation: certificate.application_generation,
      correlation_id: certificate.correlation_id,
    },
  }, context);

  assert.deepEqual(context.calls, [
    `certificate.issue:${certificate.request_id}`,
    `certificate.initial.deploy:${certificate.id}`,
  ]);
  assert.deepEqual(issuer.calls, [certificate.request_id]);
  assert.equal(sdsClient.calls[0].options.gatewaySecretName, "dns.hexmon.internal/gateway-server");
  assert.equal(pool.outbox[0].topic, "certificate.renewal.gateway_ack_reconcile_requested");
  assert.equal(pool.outbox[0].payload.application_id, "app-hex-dns");
  assert.equal(pool.outbox[0].payload.application_generation, 1);
  assert.equal(pool.outbox[0].payload.gateway_secret_name, "dns.hexmon.internal/gateway-server");

  const ackContext = {
    calls: [],
    async runSideEffectOnce(key, fn) {
      this.calls.push(key);
      const value = await fn({ idempotencyKey: key });
      return { value };
    },
  };
  await handlers["certificate.renewal.gateway_ack_reconcile_requested"](pool.outbox[0], ackContext);

  assert.deepEqual(ackContext.calls, [
    `certificate.renewal.ack:${certificate.id}:gateway-a-sds-cert-${certificate.id}`,
    "probe.run:app-hex-dns:1",
  ]);
  assert.deepEqual(probeRunClient.calls, [{
    applicationId: "app-hex-dns",
    generation: 1,
    domain: "dns.hexmon.internal",
    correlationId: "cert-initial:app-hex-dns",
  }]);
  assert.doesNotMatch(JSON.stringify({ pool, sdsClient }), /PRIVATE KEY|initial-key-ref|Authorization|Bearer|client_secret/i);
});

test("CP5 worker records certificate DNS wait without retrying issuance", async () => {
  const certificate = {
    id: "55555555-5555-4555-8555-555555555555",
    request_id: "44444444-4444-4444-8444-444444444444",
    application_id: "app-hex-dns",
    application_generation: 1,
    status: "ISSUED",
    subject: "dns.hexmon.internal",
    identity_id: "dns.hexmon.internal",
  };
  const pool = createRenewedCertificateDeploymentFakePool({
    certificate,
    applicationStatus: "WAITING_HEXDNS_AGENT",
    generationStatus: "WAITING_HEXDNS_AGENT",
  });
  const issuer = {
    calls: [],
    async issueRequest() {
      this.calls.push("unexpected");
      return { ok: true, certificate };
    },
  };
  const handlers = createWorkerHandlers(pool, {
    certificateHandlersEnabled: true,
    issuer,
    sdsRenewalClient: { enabled: false },
  });

  await handlers["certificate.requested"]({
    aggregate_id: certificate.request_id,
    payload: {
      certificate_request_id: certificate.request_id,
      application_id: certificate.application_id,
      generation: certificate.application_generation,
      correlation_id: "cert-dns-not-ready",
    },
  }, {
    async runSideEffectOnce(effectKey, callback) {
      const value = await callback({ idempotencyKey: `${effectKey}:test` });
      return { ok: true, skipped: false, effectKey, value };
    },
  });

  assert.deepEqual(issuer.calls, []);
  assert.equal(pool.activationEvents.length, 1);
  assert.equal(pool.activationEvents[0].event_type, "certificate_waiting_dns");
  assert.equal(pool.activationEvents[0].status, "CERTIFICATE_WAITING_DNS");
  assert.equal(pool.activationEvents[0].evidence.retrying_outbox_event, false);
  assert.equal(pool.audits.at(-1).action, "certificate.waiting_for_dns");
  assert.doesNotMatch(JSON.stringify(pool.activationEvents), /Authorization|Bearer|PRIVATE KEY|client_secret/i);
});

test("CP5 renewed certificate ACK reconciliation records exact SDS ACK without claiming application proof", async () => {
  const payload = {
    renewal_job_id: "11111111-1111-4111-8111-111111111111",
    previous_certificate_id: "22222222-2222-4222-8222-222222222222",
    new_certificate_id: "33333333-3333-4333-8333-333333333333",
    application_id: "app-1",
    application_generation: 3,
    correlation_id: "cert-renewal:11111111-1111-4111-8111-111111111111",
    gateway_secret_name: SDS_SECRET_NAME,
    expected_sds_version: "gateway-a-sds-cert-33333333-3333-4333-8333-333333333333",
  };
  const pool = createRenewedCertificateDeploymentFakePool({
    certificate: {
      id: payload.new_certificate_id,
      application_id: payload.application_id,
      application_generation: payload.application_generation,
      status: "ISSUED",
      serial_number: "renewed-serial-001",
      certificate_pem_path: "/var/lib/hexshield/pki/requests/renewed/gateway-server.crt",
      key_reference: "file:/var/lib/hexshield/pki/requests/renewed/gateway-server.key",
      trust_bundle_path: "/var/lib/hexshield/pki/trust/root_ca.crt",
    },
    previousCertificate: {
      id: payload.previous_certificate_id,
      status: "ISSUED",
    },
  });
  const sdsClient = {
    calls: 0,
    async getSdsState() {
      this.calls += 1;
      return {
        statusCode: 200,
        body: {
          secrets: {
            [SDS_SECRET_NAME]: {
              last_ack_version: payload.expected_sds_version,
            },
          },
        },
      };
    },
  };

  const result = await processRenewedCertificateGatewayAckEvent(pool, { payload }, { sdsClient });

  assert.equal(result.ok, true);
  assert.equal(result.gateway_secret_name, SDS_SECRET_NAME);
  assert.equal(result.sds_ack_version, payload.expected_sds_version);
  assert.equal(result.deployed_certificate_is_active_proof, false);
  assert.equal(result.gateway_ack_observed, true);
  assert.equal(result.raw_private_key_returned, false);
  assert.equal(result.key_reference_returned, false);
  assert.equal(sdsClient.calls, 1);
  assert.equal(pool.audits.length, 1);
  assert.equal(pool.audits[0].action, "certificate.renewal_gateway_ack_observed");
  assert.equal(pool.audits[0].details.deployed_certificate_is_active_proof, false);
  assert.equal(pool.audits[0].details.new_certificate_status, "DEPLOYED");
  assert.equal(pool.audits[0].details.previous_certificate_status, "RETIRED_AFTER_RENEWAL");
  assert.equal(pool.audits[0].details.previous_certificate_retired, true);
  assert.equal(pool.audits[0].details.raw_private_key_returned, false);
  assert.equal(pool.audits[0].details.key_reference_returned, false);
  assert.deepEqual(pool.statusUpdates, [
    { id: payload.new_certificate_id, status: "DEPLOYED" },
    { id: payload.previous_certificate_id, status: "RETIRED_AFTER_RENEWAL" },
  ]);
  const replay = await processRenewedCertificateGatewayAckEvent(pool, { payload }, { sdsClient });
  assert.equal(replay.ok, true);
  assert.equal(pool.audits.at(-1).details.previous_certificate_retired, true);
  assert.deepEqual(pool.statusUpdates.at(-1), { id: payload.previous_certificate_id, status: "RETIRED_AFTER_RENEWAL" });
  assert.doesNotMatch(JSON.stringify({ result, audits: pool.audits }), /gateway-server\.key|PRIVATE KEY|Authorization|Bearer|client_secret/i);
});

test("CP5 renewed certificate ACK reconciliation retries until exact SDS ACK is observed", async () => {
  const payload = {
    new_certificate_id: "33333333-3333-4333-8333-333333333333",
    gateway_secret_name: SDS_SECRET_NAME,
    expected_sds_version: "gateway-a-sds-cert-33333333-3333-4333-8333-333333333333",
  };
  const pool = createRenewedCertificateDeploymentFakePool({
    certificate: {
      id: payload.new_certificate_id,
      status: "ISSUED",
      serial_number: "renewed-serial-001",
      certificate_pem_path: "/var/lib/hexshield/pki/requests/renewed/gateway-server.crt",
      key_reference: "file:/var/lib/hexshield/pki/requests/renewed/gateway-server.key",
      trust_bundle_path: "/var/lib/hexshield/pki/trust/root_ca.crt",
    },
    previousCertificate: {
      id: payload.previous_certificate_id,
      status: "ISSUED",
    },
  });
  const sdsClient = {
    async getSdsState() {
      return {
        statusCode: 200,
        body: {
          secrets: {
            [SDS_SECRET_NAME]: {
              last_ack_version: "gateway-a-sds-v1",
            },
          },
        },
      };
    },
  };

  await assert.rejects(
    () => processRenewedCertificateGatewayAckEvent(pool, { payload }, { sdsClient }),
    (error) => error.code === "renewed_certificate_sds_ack_pending" && error.retryable === true,
  );
  assert.equal(pool.audits.length, 0);
  assert.deepEqual(pool.statusUpdates, []);
});

test("CP5 renewed certificate deployment rejects obsolete application generations before SDS rotation", async () => {
  const payload = {
    new_certificate_id: "33333333-3333-4333-8333-333333333333",
    application_id: "app-1",
    application_generation: 3,
    correlation_id: "cert-renewal:stale-generation",
  };
  const pool = createRenewedCertificateDeploymentFakePool({
    currentGeneration: 5,
    certificate: {
      id: payload.new_certificate_id,
      application_id: payload.application_id,
      application_generation: payload.application_generation,
      status: "ISSUED",
      serial_number: "renewed-serial-001",
      certificate_pem_path: "/var/lib/hexshield/pki/requests/renewed/gateway-server.crt",
      key_reference: "file:/var/lib/hexshield/pki/requests/renewed/gateway-server.key",
      trust_bundle_path: "/var/lib/hexshield/pki/trust/root_ca.crt",
    },
  });
  const sdsClient = {
    calls: [],
    async rotateRenewedCertificate(certificate) {
      this.calls.push(certificate);
      return { statusCode: 202, body: { version: `gateway-a-sds-cert-${certificate.id}` } };
    },
  };

  await assert.rejects(
    () => processRenewedCertificateDeploymentEvent(pool, { payload }, { sdsClient }),
    (error) => error.code === "renewed_certificate_application_generation_obsolete" && error.retryable === false,
  );
  assert.equal(sdsClient.calls.length, 0);
  assert.equal(pool.audits.length, 0);
  assert.equal(pool.outbox.length, 0);
});

test("CP5 current certificate ACK reconciliation reasserts SDS rotation while ACK is pending", async () => {
  const payload = {
    new_certificate_id: "33333333-3333-4333-8333-333333333333",
    application_id: "app-1",
    application_generation: 5,
    gateway_secret_name: "dns.hexmon.internal/gateway-server",
    expected_sds_version: "gateway-a-sds-cert-33333333-3333-4333-8333-333333333333",
    correlation_id: "cert-renewal:current-generation-reassert",
  };
  const pool = createRenewedCertificateDeploymentFakePool({
    currentGeneration: 5,
    certificate: {
      id: payload.new_certificate_id,
      application_id: payload.application_id,
      application_generation: payload.application_generation,
      status: "ISSUED",
      identity_id: "dns.hexmon.internal",
      subject: "CN=dns.hexmon.internal",
      serial_number: "renewed-serial-001",
      certificate_pem_path: "/var/lib/hexshield/pki/requests/renewed/gateway-server.crt",
      key_reference: "file:/var/lib/hexshield/pki/requests/renewed/gateway-server.key",
      trust_bundle_path: "/var/lib/hexshield/pki/trust/root_ca.crt",
    },
  });
  const sdsClient = {
    rotations: [],
    async getSdsState() {
      return {
        statusCode: 200,
        body: {
          secrets: {
            [payload.gateway_secret_name]: {
              last_ack_version: "gateway-a-sds-cert-stale",
            },
          },
        },
      };
    },
    async rotateRenewedCertificate(certificate, options) {
      this.rotations.push({ certificate, options });
      return { statusCode: 202, body: { version: payload.expected_sds_version } };
    },
  };

  await assert.rejects(
    () => processRenewedCertificateGatewayAckEvent(pool, { payload }, { sdsClient }),
    (error) => error.code === "renewed_certificate_sds_ack_pending" && error.retryable === true,
  );
  assert.equal(sdsClient.rotations.length, 1);
  assert.equal(sdsClient.rotations[0].certificate.id, payload.new_certificate_id);
  assert.equal(sdsClient.rotations[0].options.gatewaySecretName, payload.gateway_secret_name);
  assert.equal(pool.audits.length, 0);
  assert.deepEqual(pool.statusUpdates, []);
});

test("CP5 renewed certificate deployment fails closed before SDS for unsafe certificate rows", async () => {
  const payload = {
    new_certificate_id: "33333333-3333-4333-8333-333333333333",
    correlation_id: "cert-renewal:unsafe",
  };
  const pool = createRenewedCertificateDeploymentFakePool({
    certificate: {
      id: payload.new_certificate_id,
      status: "PENDING",
      serial_number: "renewed-serial-001",
      certificate_pem_path: "/var/lib/hexshield/pki/requests/renewed/gateway-server.crt",
      key_reference: "file:/var/lib/hexshield/pki/requests/renewed/gateway-server.key",
      trust_bundle_path: "/var/lib/hexshield/pki/trust/root_ca.crt",
    },
  });
  const sdsClient = {
    calls: [],
    async rotateRenewedCertificate(certificate) {
      this.calls.push(certificate);
      return { statusCode: 202, body: { version: "unused" } };
    },
  };

  await assert.rejects(
    () => processRenewedCertificateDeploymentEvent(pool, { payload }, { sdsClient }),
    (error) => error.code === "renewed_certificate_not_issued" && error.retryable === false,
  );
  assert.equal(sdsClient.calls.length, 0);
  assert.equal(pool.audits.length, 0);
});

test("CP5 renewal issuance event marks retryable failure without leaking key references", async () => {
  const payload = renewalPayload();
  const pool = createRenewalIssuanceFakePool({ payload });
  const error = new Error("temporary CA outage");
  error.code = "ca_temporarily_unavailable";
  error.retryable = true;
  const issuer = {
    async issueRequest() {
      throw error;
    },
  };

  await assert.rejects(() => processRenewalIssuanceEvent(pool, { payload }, { issuer }), /temporary CA outage/);
  assert.equal(pool.renewalStatuses.at(-1).status, "FAILED_RETRYABLE");
  const failureAudit = pool.audits.find((audit) => audit.action === "certificate.renewal_failed");
  assert.equal(failureAudit.details.retryable, true);
  assert.equal(failureAudit.details.raw_private_key_returned, false);
  assert.equal(failureAudit.details.previous_key_reference_returned, false);
  assert.doesNotMatch(JSON.stringify(pool), /PRIVATE KEY|previous-key-ref|Authorization|Bearer|client_secret/i);
});

test("CP5 renewal event payload fails closed without new key and overlap flags", () => {
  const invalid = validateRenewalEventPayload({ ...renewalPayload(), force_new_private_key: false });
  const missingOverlap = validateRenewalEventPayload({ ...renewalPayload(), overlap_required: false });

  assert.equal(invalid.ok, false);
  assert.equal(invalid.reason, "FORCE_NEW_PRIVATE_KEY_REQUIRED");
  assert.equal(missingOverlap.ok, false);
  assert.equal(missingOverlap.reason, "OVERLAP_REQUIRED");
});

test("CP5 worker registers renewed certificate deployment handler and disabled client retries safely", async () => {
  const pool = createRenewedCertificateDeploymentFakePool({
    certificate: {
      id: "33333333-3333-4333-8333-333333333333",
      status: "ISSUED",
      serial_number: "renewed-serial-001",
      certificate_pem_path: "/var/lib/hexshield/pki/requests/renewed/gateway-server.crt",
      key_reference: "file:/var/lib/hexshield/pki/requests/renewed/gateway-server.key",
      trust_bundle_path: "/var/lib/hexshield/pki/trust/root_ca.crt",
    },
  });
  const handlers = createWorkerHandlers(pool, {
    certificateHandlersEnabled: true,
    issuer: { async issueRequest() {} },
    sdsRenewalClient: {
      enabled: false,
      async rotateRenewedCertificate() {
        throw Object.assign(new Error("not configured"), {
          code: "renewed_certificate_sds_deployment_not_configured",
          retryable: true,
        });
      },
      async getSdsState() {
        return {
          statusCode: 200,
          body: {
            secrets: {
              [SDS_SECRET_NAME]: {
                last_ack_version: "gateway-a-sds-cert-33333333-3333-4333-8333-333333333333",
              },
            },
          },
        };
      },
    },
  });
  const handler = handlers["certificate.renewal.deployment_requested"];
  const ackHandler = handlers["certificate.renewal.gateway_ack_reconcile_requested"];
  const context = {
    calls: [],
    async runSideEffectOnce(key, fn) {
      this.calls.push(key);
      return fn({ idempotencyKey: key });
    },
  };

  assert.equal(typeof handler, "function");
  await assert.rejects(
    () => handler({
      aggregate_id: pool.certificate.id,
      payload: {
        new_certificate_id: pool.certificate.id,
        correlation_id: "cert-renewal:worker-disabled",
      },
    }, context),
    (error) => error.code === "renewed_certificate_sds_deployment_not_configured" && error.retryable === true,
  );
  assert.deepEqual(context.calls, [`certificate.renewal.deploy:${pool.certificate.id}`]);
  assert.equal(pool.audits.length, 0);

  const ackContext = {
    calls: [],
    async runSideEffectOnce(key, fn) {
      this.calls.push(key);
      return fn({ idempotencyKey: key });
    },
  };
  await ackHandler({
    aggregate_id: pool.certificate.id,
    payload: {
      new_certificate_id: pool.certificate.id,
      gateway_secret_name: SDS_SECRET_NAME,
      expected_sds_version: "gateway-a-sds-cert-33333333-3333-4333-8333-333333333333",
      correlation_id: "cert-renewal:worker-ack",
    },
  }, ackContext);
  assert.deepEqual(ackContext.calls, [`certificate.renewal.ack:${pool.certificate.id}:gateway-a-sds-cert-33333333-3333-4333-8333-333333333333`]);
  assert.equal(pool.audits.at(-1).action, "certificate.renewal_gateway_ack_observed");
});

test("CP5 worker triggers independent probe after certificate SDS ACK when configured", async () => {
  const pool = createRenewedCertificateDeploymentFakePool({
    certificate: {
      id: "33333333-3333-4333-8333-333333333333",
      application_id: "app-1",
      application_generation: 3,
      status: "ISSUED",
      serial_number: "renewed-serial-001",
      certificate_pem_path: "/var/lib/hexshield/pki/requests/renewed/gateway-server.crt",
      key_reference: "file:/var/lib/hexshield/pki/requests/renewed/gateway-server.key",
      trust_bundle_path: "/var/lib/hexshield/pki/trust/root_ca.crt",
      subject: "dns.hexmon.internal",
    },
  });
  const probeRunClient = {
    enabled: true,
    calls: [],
    async runApplicationProbe(target) {
      this.calls.push(target);
      return { statusCode: 202, body: { ok: true, activation_status: "ACTIVE" } };
    },
  };
  const handlers = createWorkerHandlers(pool, {
    certificateHandlersEnabled: true,
    issuer: { async issueRequest() {} },
    probeRunClient,
    sdsRenewalClient: {
      enabled: true,
      async rotateRenewedCertificate() {},
      async getSdsState() {
        return {
          statusCode: 200,
          body: {
            secrets: {
              "dns.hexmon.internal/gateway-server": {
                last_ack_version: "gateway-a-sds-cert-33333333-3333-4333-8333-333333333333",
              },
            },
          },
        };
      },
    },
  });
  const context = {
    calls: [],
    async runSideEffectOnce(key, fn) {
      this.calls.push(key);
      const value = await fn({ idempotencyKey: key });
      return { ok: true, skipped: false, effectKey: key, value };
    },
  };

  await handlers["certificate.renewal.gateway_ack_reconcile_requested"]({
    aggregate_id: pool.certificate.id,
    payload: {
      new_certificate_id: pool.certificate.id,
      application_id: "app-1",
      application_generation: 3,
      gateway_secret_name: "dns.hexmon.internal/gateway-server",
      expected_sds_version: "gateway-a-sds-cert-33333333-3333-4333-8333-333333333333",
      correlation_id: "cert-renewal:worker-ack",
    },
  }, context);

  assert.deepEqual(context.calls, [
    `certificate.renewal.ack:${pool.certificate.id}:gateway-a-sds-cert-33333333-3333-4333-8333-333333333333`,
    "probe.run:app-1:3",
  ]);
  assert.deepEqual(probeRunClient.calls, [{
    applicationId: "app-1",
    generation: 3,
    domain: "dns.hexmon.internal",
    correlationId: "cert-renewal:worker-ack",
  }]);
});

test("CP5 worker revalidates skipped certificate SDS ACK before probing", async () => {
  const expectedVersion = "gateway-a-sds-cert-33333333-3333-4333-8333-333333333333";
  const pool = createRenewedCertificateDeploymentFakePool({
    currentGeneration: 5,
    certificate: {
      id: "33333333-3333-4333-8333-333333333333",
      application_id: "app-1",
      application_generation: 5,
      status: "DEPLOYED",
      serial_number: "renewed-serial-001",
      certificate_pem_path: "/var/lib/hexshield/pki/requests/renewed/gateway-server.crt",
      key_reference: "file:/var/lib/hexshield/pki/requests/renewed/gateway-server.key",
      trust_bundle_path: "/var/lib/hexshield/pki/trust/root_ca.crt",
      identity_id: "dns.hexmon.internal",
    },
  });
  const probeRunClient = {
    enabled: true,
    calls: [],
    async runApplicationProbe(target) {
      this.calls.push(target);
      return { statusCode: 202, body: { ok: true, activation_status: "ACTIVE" } };
    },
  };
  const handlers = createWorkerHandlers(pool, {
    certificateHandlersEnabled: true,
    issuer: { async issueRequest() {} },
    probeRunClient,
    sdsRenewalClient: {
      enabled: true,
      async rotateRenewedCertificate() {
        throw new Error("unexpected rotation");
      },
      async getSdsState() {
        return {
          statusCode: 200,
          body: {
            secrets: {
              "dns.hexmon.internal/gateway-server": {
                last_ack_version: expectedVersion,
              },
            },
          },
        };
      },
    },
  });
  const context = {
    calls: [],
    async runSideEffectOnce(key, fn) {
      this.calls.push(key);
      if (key.startsWith("certificate.renewal.ack:")) {
        return { ok: true, skipped: true, effectKey: key };
      }
      const value = await fn({ idempotencyKey: key });
      return { ok: true, skipped: false, effectKey: key, value };
    },
  };

  await handlers["certificate.renewal.gateway_ack_reconcile_requested"]({
    aggregate_id: pool.certificate.id,
    payload: {
      new_certificate_id: pool.certificate.id,
      application_id: "app-1",
      application_generation: 5,
      gateway_secret_name: "dns.hexmon.internal/gateway-server",
      expected_sds_version: expectedVersion,
      correlation_id: "cert-renewal:worker-ack-skipped",
    },
  }, context);

  assert.deepEqual(context.calls, [
    `certificate.renewal.ack:${pool.certificate.id}:${expectedVersion}`,
    `certificate.renewal.ack.verify:${pool.certificate.id}:${expectedVersion}`,
    "probe.run:app-1:5",
  ]);
  assert.deepEqual(probeRunClient.calls, [{
    applicationId: "app-1",
    generation: 5,
    domain: "dns.hexmon.internal",
    correlationId: "cert-renewal:worker-ack-skipped",
  }]);
});

test("CP5 SDS renewal deployment client requires explicit HTTPS mTLS configuration", () => {
  assert.equal(createSdsRenewalDeploymentClientFromEnv({}).enabled, false);
  assert.throws(
    () => createSdsRenewalDeploymentClientFromEnv({
      HEXSHIELD_CP5_RENEWAL_SDS_DEPLOYMENT_ENABLED: "true",
      HEXSHIELD_SDS_RENEWED_CERTIFICATE_DEPLOYMENT_URL: "http://hexshield-sds:8087/rotate-renewed-certificate",
    }),
    (error) => error.code === "sds_renewed_certificate_deployment_url_unsafe",
  );
  assert.throws(
    () => createSdsRenewalDeploymentClientFromEnv({
      HEXSHIELD_CP5_RENEWAL_SDS_DEPLOYMENT_ENABLED: "true",
      HEXSHIELD_SDS_RENEWED_CERTIFICATE_DEPLOYMENT_URL: "https://hexshield-sds:8087/rotate-renewed-certificate",
      HEXSHIELD_SDS_GATEWAY_SERVERNAME: "not a dns name",
    }),
    (error) => error.code === "sds_renewed_certificate_deployment_servername_invalid",
  );
  assert.throws(
    () => createSdsRenewalDeploymentClientFromEnv({
      HEXSHIELD_CP5_RENEWAL_SDS_DEPLOYMENT_ENABLED: "true",
      HEXSHIELD_SDS_RENEWED_CERTIFICATE_DEPLOYMENT_URL: "https://hexshield-sds:8087/rotate-renewed-certificate",
      HEXSHIELD_SDS_GATEWAY_SERVERNAME: "sds.hexshield.test",
    }),
    (error) => error.code === "sds_renewed_certificate_deployment_tls_incomplete",
  );
});

test("CP5 independent probe runner requires explicit safe runtime configuration", () => {
  assert.equal(createProbeRunClientFromEnv({}).enabled, false);
  assert.throws(
    () => createProbeRunClientFromEnv({
      HEXSHIELD_PROBE_RUN_ENABLED: "true",
      HEXSHIELD_PROBE_RUN_URL: "http://hexshield-probe:8084/run-once",
    }),
    (error) => error.code === "independent_probe_run_url_http_not_allowed",
  );
  assert.throws(
    () => createProbeRunClientFromEnv({
      HEXSHIELD_PROBE_RUN_ENABLED: "true",
      HEXSHIELD_DEPLOYMENT_PROFILE: "lab",
      HEXSHIELD_PROBE_RUN_URL: "http://hexshield-probe:8084/run-once?domain=dns.hexmon.internal",
    }),
    (error) => error.code === "independent_probe_run_url_unsafe",
  );
  assert.equal(createProbeRunClientFromEnv({
    HEXSHIELD_PROBE_RUN_ENABLED: "true",
    HEXSHIELD_DEPLOYMENT_PROFILE: "lab",
    HEXSHIELD_PROBE_RUN_URL: "http://hexshield-probe:8084/run-once",
  }).enabled, true);
});

test("CP5 worker refuses renewal scheduler when issuance handler is absent", async () => {
  const pool = {
    async connect() {
      return {
        query: async () => ({ rowCount: 0, rows: [] }),
        release: () => {},
      };
    },
    async query() {
      return { rowCount: 0, rows: [] };
    },
  };

  await assert.rejects(
    () => runWorkerOnce({ pool, handlers: {}, renewalsEnabled: true }),
    /requires certificate renewal issuance handler configuration/,
  );
});

test("CP5 worker keeps initial certificate requests retryable when issuance is disabled", async () => {
  const handlers = createWorkerHandlers({}, {
    certificateHandlersEnabled: false,
    certificateIssuanceDisabledRetryDelayMs: 12345,
    certificateIssuanceDisabledMaxAttempts: 234,
  });

  assert.equal(typeof handlers["certificate.requested"], "function");
  await assert.rejects(
    () => handlers["certificate.requested"]({
      topic: "certificate.requested",
      aggregate_id: "cert-request-1",
      payload: {
        certificate_request_id: "cert-request-1",
        application_id: "app-1",
        correlation_id: "cert-disabled-correlation",
      },
    }, {}),
    (error) => {
      assert.equal(error.code, "certificate_issuance_disabled");
      assert.equal(error.retryable, true);
      assert.equal(error.retryDelayMs, 12345);
      assert.equal(error.maxAttempts, 234);
      assert.doesNotMatch(error.message, /Authorization|Bearer|PRIVATE KEY|client_secret/i);
      return true;
    },
  );
});

test("CP5 worker loop propagates renewal scheduling configuration", async () => {
  const cycleCalls = [];
  const logs = [];
  const pool = createMigrationOnlyPool();
  await runWorkerLoop({
    pool,
    handlers: {
      "certificate.renewal.requested": async () => {},
    },
    renewalsEnabled: true,
    workerId: "cp5-loop-worker",
    intervalMs: 0,
    maxIterations: 1,
    sleep: async () => {},
    logger: (line) => logs.push(JSON.parse(line)),
    processCycle: async (_pool, options) => {
      cycleCalls.push(options);
      return {
        processed: 0,
        failed: 0,
        lease_lost: 0,
        renewal_jobs_selected: 1,
        renewal_jobs_skipped: 0,
      };
    },
  });

  assert.equal(cycleCalls.length, 1);
  assert.equal(cycleCalls[0].renewalsEnabled, true);
  assert.equal(cycleCalls[0].workerId, "cp5-loop-worker");
  assert.equal(logs.length, 1);
  assert.equal(logs[0].renewal_jobs_selected, 1);
  assert.doesNotMatch(JSON.stringify(logs), /Authorization|Bearer|PRIVATE KEY|client_secret/i);
});

test("CP5 SDS rotation can push a renewed certificate version without exposing key references", async () => {
  const state = createSdsState();
  const pushed = [];
  state.streams.add({ write: (response) => pushed.push(response) });
  const result = await rotateSdsSecretFromCertificateVersion({
    state,
    certificateVersion: {
      id: "55555555-5555-4555-8555-555555555555",
      status: "ISSUED",
      serial_number: "renewed-serial-001",
      certificate_pem_path: "/var/lib/hexshield/pki/requests/renewed/gateway-server.crt",
      key_reference: "file:/var/lib/hexshield/pki/requests/renewed/gateway-server.key",
    },
    validateFiles: false,
  });

  assert.equal(result.statusCode, 202);
  assert.equal(result.body.action, "rotate-renewed-certificate");
  assert.equal(result.body.version, "gateway-a-sds-cert-55555555-5555-4555-8555-555555555555");
  assert.equal(result.body.certificate_id, "55555555-5555-4555-8555-555555555555");
  assert.equal(result.body.serial_number, "renewed-serial-001");
  assert.equal(result.body.raw_private_key_returned, false);
  assert.equal(result.body.key_reference_returned, false);
  assert.equal(pushed.at(-1).version_info, result.body.version);
  assert.equal(state.secrets[SDS_SECRET_NAME].last_known_good_version, null);
  const ack = await processSecretDiscoveryRequest({
    body: {
      node: { id: "gateway-a" },
      resource_names: [SDS_SECRET_NAME],
      version_info: pushed.at(-1).version_info,
      response_nonce: pushed.at(-1).nonce,
    },
    state,
    respondOnAck: false,
  });
  assert.equal(ack.statusCode, 200);
  assert.equal(state.secrets[SDS_SECRET_NAME].last_known_good_version, result.body.version);
  assert.equal(state.secrets[SDS_SECRET_NAME].last_certificate_id, "55555555-5555-4555-8555-555555555555");
  assert.equal(state.secrets[SDS_SECRET_NAME].last_serial_number, "renewed-serial-001");
  assert.doesNotMatch(JSON.stringify(result.body), /gateway-server\.key|PRIVATE KEY|Authorization|Bearer|client_secret/i);
});

test("CP5 SDS rotation accepts deployed certificates for idempotent reassertion", async () => {
  const state = createSdsState();
  const pushed = [];
  state.streams.add({ write: (response) => pushed.push(response) });
  const result = await rotateSdsSecretFromCertificateVersion({
    state,
    certificateVersion: {
      id: "55555555-5555-4555-8555-555555555555",
      status: "DEPLOYED",
      serial_number: "renewed-serial-001",
      certificate_pem_path: "/var/lib/hexshield/pki/requests/renewed/gateway-server.crt",
      key_reference: "file:/var/lib/hexshield/pki/requests/renewed/gateway-server.key",
    },
    validateFiles: false,
  });

  assert.equal(result.statusCode, 202);
  assert.equal(result.body.version, "gateway-a-sds-cert-55555555-5555-4555-8555-555555555555");
  assert.equal(pushed.at(-1).version_info, result.body.version);
  assert.doesNotMatch(JSON.stringify(result.body), /gateway-server\.key|PRIVATE KEY|Authorization|Bearer|client_secret/i);
});

test("CP5 renewed SDS control rotation reads serial from a PEM chain", async (t) => {
  const openssl = spawnSync("openssl", ["version"], { encoding: "utf8" });
  if (openssl.status !== 0) {
    t.skip("openssl is required to generate the temporary certificate fixture");
    return;
  }

  const tempDir = mkdtempSync(join(tmpdir(), "hexshield-cp5-renewal-chain-"));
  try {
    const certPath = join(tempDir, "gateway-server-v2.crt");
    const keyPath = join(tempDir, "gateway-server-v2.key");
    const generated = spawnSync("openssl", [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-subj",
      "/CN=app.hexshield.test",
      "-addext",
      "subjectAltName=DNS:app.hexshield.test",
      "-addext",
      "extendedKeyUsage=serverAuth",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "1",
    ], { encoding: "utf8" });
    assert.equal(generated.status, 0);
    const leaf = await readFile(certPath, "utf8");
    await writeFile(certPath, `${leaf}\n${leaf}`);

    const state = createSdsState();
    const pushed = [];
    state.streams.add({ write: (response) => pushed.push(response) });
    const previousCert = process.env.HEXSHIELD_SDS_ROTATED_GATEWAY_CERT;
    const previousKey = process.env.HEXSHIELD_SDS_ROTATED_GATEWAY_KEY;
    const previousAllowedRoot = process.env.HEXSHIELD_SDS_ALLOWED_PKI_ROOT;
    process.env.HEXSHIELD_SDS_ROTATED_GATEWAY_CERT = certPath;
    process.env.HEXSHIELD_SDS_ROTATED_GATEWAY_KEY = keyPath;
    process.env.HEXSHIELD_SDS_ALLOWED_PKI_ROOT = tempDir;
    let result;
    try {
      result = await rotateRenewedCertificateFromControlRequest({
        state,
        body: null,
        stateStore: null,
      });
    } finally {
      if (previousCert === undefined) {
        delete process.env.HEXSHIELD_SDS_ROTATED_GATEWAY_CERT;
      } else {
        process.env.HEXSHIELD_SDS_ROTATED_GATEWAY_CERT = previousCert;
      }
      if (previousKey === undefined) {
        delete process.env.HEXSHIELD_SDS_ROTATED_GATEWAY_KEY;
      } else {
        process.env.HEXSHIELD_SDS_ROTATED_GATEWAY_KEY = previousKey;
      }
      if (previousAllowedRoot === undefined) {
        delete process.env.HEXSHIELD_SDS_ALLOWED_PKI_ROOT;
      } else {
        process.env.HEXSHIELD_SDS_ALLOWED_PKI_ROOT = previousAllowedRoot;
      }
    }

    assert.equal(result.statusCode, 202);
    assert.equal(result.body.action, "rotate-renewed-certificate");
    assert.equal(result.body.raw_private_key_returned, false);
    assert.equal(result.body.key_reference_returned, false);
    assert.equal(pushed.length, 1);
    assert.match(result.body.serial_number, /^[0-9A-F]+$/);
    assert.doesNotMatch(JSON.stringify(result.body), /PRIVATE KEY|Authorization|Bearer|client_secret/i);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("CP5 SDS rotation rejects non-file or unissued renewed certificate versions", async () => {
  const state = createSdsState();
  state.streams.add({ write: () => {} });

  await assert.rejects(
    () => rotateSdsSecretFromCertificateVersion({
      state,
      certificateVersion: {
        id: "66666666-6666-4666-8666-666666666666",
        status: "REQUESTED",
        serial_number: "pending",
        certificate_pem_path: "/var/lib/hexshield/pki/requests/pending/gateway-server.crt",
        key_reference: "file:/var/lib/hexshield/pki/requests/pending/gateway-server.key",
      },
      validateFiles: false,
    }),
    /must be ISSUED/,
  );
  await assert.rejects(
    () => rotateSdsSecretFromCertificateVersion({
      state,
      certificateVersion: {
        id: "77777777-7777-4777-8777-777777777777",
        status: "ISSUED",
        serial_number: "bad-key-ref",
        certificate_pem_path: "/var/lib/hexshield/pki/requests/bad/gateway-server.crt",
        key_reference: "hsm:slot-1/key-1",
      },
      validateFiles: false,
    }),
    /file key reference/,
  );
});

test("CP5 renewed SDS runtime smoke is exposed and checks served serial plus NACK recovery", async () => {
  const [packageJson, script, sdsServer] = await Promise.all([
    readFile(new URL("../package.json", import.meta.url), "utf8").then(JSON.parse),
    readFile(new URL("../scripts/cp5/renewed-sds-runtime-smoke.mjs", import.meta.url), "utf8"),
    readFile(new URL("../services/sds/server.js", import.meta.url), "utf8"),
  ]);

  assert.equal(packageJson.scripts["cp5:renewed-sds-runtime-smoke"], "node scripts/cp5/renewed-sds-runtime-smoke.mjs");
  assert.match(sdsServer, /rotate-renewed-certificate/);
  assert.match(sdsServer, /rotateSdsSecretFromCertificateVersion/);
  assert.match(script, /live_served_serial_matches_renewed_certificate/);
  assert.match(script, /served_serial_changed_after_renewal/);
  assert.match(script, /serial_retained_after_invalid_renewed_sds/);
  assert.match(script, /contains_live_hexdns_evidence:\s*false/);
  assert.match(script, /contains_human_qa_signoff:\s*false/);
  assert.match(script, /key_reference_returned/);
});

test("CP5 revocation plan is targeted and does not require global rotation", () => {
  const plan = buildCertificateRevocationPlan({
    id: "88888888-8888-4888-8888-888888888888",
    serial_number: "revoked-serial-001",
    fingerprint: "sha256-revoked",
    identity_id: "app.hexshield.test",
    key_reference: "file:/var/lib/hexshield/pki/requests/app/gateway-server.key",
  }, {
    reason: "incident-response",
    revokedAt: "2026-07-24T00:00:00.000Z",
  });

  assert.equal(plan.ok, true);
  assert.equal(plan.global_rotation_required, false);
  assert.equal(plan.entries.some((entry) => entry.type === "certificate_id"), true);
  assert.equal(plan.entries.some((entry) => entry.type === "serial"), true);
  assert.equal(plan.entries.some((entry) => entry.type === "fingerprint"), true);
  assert.equal(plan.entries.some((entry) => entry.type === "identity"), true);
  assert.equal(plan.raw_private_key_returned, false);
  assert.equal(plan.key_reference_returned, false);
  assert.doesNotMatch(JSON.stringify(plan), /gateway-server\.key|PRIVATE KEY|Authorization|Bearer|client_secret/i);
});

test("CP5 activation gate blocks revoked or expired certificates", () => {
  const certificate = {
    id: "99999999-9999-4999-8999-999999999999",
    serial_number: "active-serial-001",
    fingerprint: "sha256-active",
    identity_id: "app.hexshield.test",
    not_after: "2026-08-01T00:00:00.000Z",
  };
  const allowed = evaluateCertificateActivationGate(certificate, {
    now: "2026-07-24T00:00:00.000Z",
    denylist: [],
  });
  const revoked = evaluateCertificateActivationGate(certificate, {
    now: "2026-07-24T00:00:00.000Z",
    denylist: [{ type: "serial", value: "active-serial-001", reason: "compromised" }],
  });
  const expired = evaluateCertificateActivationGate(certificate, {
    now: "2026-08-02T00:00:00.000Z",
    denylist: [],
  });

  assert.equal(allowed.ok, true);
  assert.equal(allowed.status, "ACTIVATION_ALLOWED");
  assert.equal(revoked.ok, false);
  assert.equal(revoked.status, "ACTIVATION_BLOCKED");
  assert.deepEqual(revoked.failures, ["certificate_revoked"]);
  assert.equal(revoked.matched_revocations[0].type, "serial");
  assert.equal(expired.ok, false);
  assert.deepEqual(expired.failures, ["certificate_expired"]);
  assert.equal(revoked.raw_private_key_returned, false);
  assert.equal(revoked.key_reference_returned, false);
});

test("CP5 trust-bundle transition plan includes overlap and final accepted versions", () => {
  const plan = buildTrustBundleTransitionPlan({
    currentTrustBundleVersion: "root-ca-v1",
    nextTrustBundleVersion: "root-ca-v2",
    overlapUntil: "2026-08-01T00:00:00.000Z",
    correlationId: "trust-transition-001",
  });

  assert.equal(plan.ok, true);
  assert.deepEqual(plan.accepted_versions_during_overlap, ["root-ca-v1", "root-ca-v2"]);
  assert.deepEqual(plan.final_accepted_versions, ["root-ca-v2"]);
  assert.equal(plan.rollback_allowed_until, "2026-08-01T00:00:00.000Z");
  assert.equal(plan.raw_private_key_returned, false);
  assert.equal(plan.raw_ca_bytes_returned, false);
  assert.doesNotMatch(JSON.stringify(plan), /BEGIN CERTIFICATE|PRIVATE KEY|Authorization|Bearer|client_secret/i);
});

test("CP5 trust-bundle gate rejects unknown or stale overlap versions", () => {
  const accepted = evaluateTrustBundleTransitionGate({
    servedTrustBundleVersion: "root-ca-v2",
    acceptedVersions: ["root-ca-v1", "root-ca-v2"],
    now: "2026-07-24T00:00:00.000Z",
    overlapUntil: "2026-08-01T00:00:00.000Z",
  });
  const unknown = evaluateTrustBundleTransitionGate({
    servedTrustBundleVersion: "root-ca-v3",
    acceptedVersions: ["root-ca-v1", "root-ca-v2"],
  });
  const staleOverlap = evaluateTrustBundleTransitionGate({
    servedTrustBundleVersion: "root-ca-v2",
    acceptedVersions: ["root-ca-v1", "root-ca-v2"],
    now: "2026-08-02T00:00:00.000Z",
    overlapUntil: "2026-08-01T00:00:00.000Z",
  });

  assert.equal(accepted.ok, true);
  assert.equal(accepted.status, "TRUST_BUNDLE_ACCEPTED");
  assert.equal(unknown.ok, false);
  assert.deepEqual(unknown.failures, ["served_trust_bundle_not_accepted"]);
  assert.equal(staleOverlap.ok, false);
  assert.deepEqual(staleOverlap.failures, ["stale_overlap_versions_still_accepted"]);
  assert.equal(staleOverlap.raw_ca_bytes_returned, false);
});

test("CP5 activation saga recovery advances safely from persisted event shapes", () => {
  const dns = buildActivationSagaEvent({
    generation: 4,
    step: "DNS_OBSERVED",
    status: "PASSED",
    evidence: { dns_state: "DNS_OBSERVED" },
    correlationId: "activation-4-dns",
  });
  const cert = buildActivationSagaEvent({
    generation: 4,
    step: "CERTIFICATE_ISSUED",
    status: "PASSED",
    evidence: {
      certificate_id: "cert-4",
      certificate_serial: "serial-4",
      key_reference: "file:/var/lib/hexshield/pki/requests/app/gateway-server.key",
    },
    correlationId: "activation-4-cert",
  });
  const progress = evaluateActivationSagaRecovery({
    currentGeneration: 4,
    events: [dns.event, cert.event],
  });

  assert.equal(dns.ok, true);
  assert.equal(cert.ok, true);
  assert.equal(progress.ok, false);
  assert.equal(progress.status, "IN_PROGRESS");
  assert.equal(progress.next_step, "SDS_ROTATED");
  assert.equal(progress.next_generation, 4);
  assert.equal(progress.rollback_allowed, false);
  assert.doesNotMatch(JSON.stringify({ dns, cert, progress }), /gateway-server\.key|PRIVATE KEY|Authorization|Bearer|client_secret/i);
});

test("CP5 activation saga requires forward recovery after unsafe material failure", () => {
  const failed = buildActivationSagaEvent({
    generation: 8,
    step: "SDS_ROTATED",
    status: "FAILED",
    evidence: { failure_code: "sds_nack" },
    correlationId: "activation-8-sds-failed",
  });
  const recovery = evaluateActivationSagaRecovery({
    currentGeneration: 8,
    events: [failed.event],
  });

  assert.equal(failed.ok, true);
  assert.equal(recovery.ok, false);
  assert.equal(recovery.status, "FORWARD_RECOVERY_REQUIRED");
  assert.equal(recovery.failed_step, "SDS_ROTATED");
  assert.equal(recovery.next_generation, 9);
  assert.equal(recovery.rollback_allowed, false);
  assert.equal(recovery.raw_private_key_returned, false);
  assert.equal(recovery.raw_dns01_value_returned, false);
});

function renewalJob(id, certificateId, dueAt, { scope = "dev-step-ca", expired = false } = {}) {
  return {
    id,
    certificate_id: certificateId,
    application_id: `app-${certificateId}`,
    due_at: dueAt,
    status: "SCHEDULED",
    attempts: 0,
    rate_limit_scope: scope,
    certificate_expired: expired,
  };
}

function renewalPayload() {
  return {
    renewal_job_id: "11111111-1111-4111-8111-111111111111",
    previous_certificate_id: "22222222-2222-4222-8222-222222222222",
    correlation_id: "cert-renewal:11111111-1111-4111-8111-111111111111",
    application_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    application_generation: 3,
    profile_id: "gateway-server",
    identity_type: "dns",
    identity_id: "app.hexshield.test",
    subject: "app.hexshield.test",
    sans: ["app.hexshield.test"],
    force_new_private_key: true,
    overlap_required: true,
  };
}

function createRenewalFakePool(rows) {
  const pool = {
    rows,
    outbox: [],
    updates: [],
    audits: [],
    async connect() {
      return {
        query: async (sql, params = []) => {
          if (sql.includes("FROM certificate_renewal_jobs")) {
            return { rowCount: rows.length, rows };
          }
          if (sql.includes("INSERT INTO outbox_events")) {
            pool.outbox.push({ topic: params[0], aggregate_id: params[1], payload: params[2] });
            return { rowCount: 1, rows: [] };
          }
          if (sql.includes("UPDATE certificate_renewal_jobs")) {
            pool.updates.push({ id: params[0], status: "REQUESTED" });
            return { rowCount: 1, rows: [] };
          }
          if (sql.includes("INSERT INTO audit_events")) {
            pool.audits.push({ correlation_id: params[0], application_id: params[1], details: params[2] });
            return { rowCount: 1, rows: [] };
          }
          return { rowCount: 0, rows: [] };
        },
        release: () => {},
      };
    },
  };
  return pool;
}

function createMigrationOnlyPool() {
  return {
    async connect() {
      return {
        async query(sql) {
          if (String(sql).includes("SELECT 1 FROM schema_migrations")) {
            return { rowCount: 1, rows: [{ "?column?": 1 }] };
          }
          return { rowCount: 0, rows: [] };
        },
        release() {},
      };
    },
  };
}

function createRenewalIssuanceFakePool({ payload }) {
  const pool = {
    payload,
    requests: [],
    renewalStatuses: [],
    outbox: [],
    audits: [],
    async connect() {
      return {
        query: async (sql, params = []) => {
          if (sql.includes("FROM certificate_renewal_jobs") && sql.includes("JOIN certificate_versions")) {
            return {
              rowCount: 1,
              rows: [{
                id: payload.renewal_job_id,
                status: "REQUESTED",
                certificate_id: payload.previous_certificate_id,
                key_reference: "previous-key-ref",
              }],
            };
          }
          if (sql.includes("SELECT id FROM certificate_requests")) {
            return { rowCount: 0, rows: [] };
          }
          if (sql.includes("INSERT INTO certificate_requests")) {
            const request = {
              id: "44444444-4444-4444-8444-444444444444",
              application_id: params[0],
              status: "REQUESTED",
              idempotency_key: params[8],
            };
            pool.requests.push(request);
            return { rowCount: 1, rows: [request] };
          }
          if (sql.includes("UPDATE certificate_renewal_jobs SET status = 'ISSUING'")) {
            pool.renewalStatuses.push({ id: params[0], status: "ISSUING" });
            return { rowCount: 1, rows: [] };
          }
          if (sql.includes("UPDATE certificate_renewal_jobs SET status = 'COMPLETED'")) {
            pool.renewalStatuses.push({ id: params[0], status: "COMPLETED" });
            return { rowCount: 1, rows: [] };
          }
          if (sql.includes("INSERT INTO outbox_events")) {
            pool.outbox.push({ topic: params[0], aggregate_id: params[1], payload: params[2] });
            return { rowCount: 1, rows: [] };
          }
          if (sql.includes("UPDATE certificate_renewal_jobs SET status = $2")) {
            pool.renewalStatuses.push({ id: params[0], status: params[1] });
            return { rowCount: 1, rows: [] };
          }
          if (sql.includes("INSERT INTO audit_events")) {
            const match = sql.match(/VALUES \('([^']+)'/);
            pool.audits.push({
              action: match?.[1],
              correlation_id: params[0],
              application_id: params[1],
              details: params[2],
            });
            return { rowCount: 1, rows: [] };
          }
          return { rowCount: 0, rows: [] };
        },
        release: () => {},
      };
    },
  };
  return pool;
}

function createRenewedCertificateDeploymentFakePool({
  certificate,
  previousCertificate = null,
  applicationStatus = "DNS_OBSERVED",
  generationStatus = "DNS_OBSERVED",
  currentGeneration = certificate?.application_generation,
}) {
  const certificates = new Map([
    [certificate?.id, certificate],
    [previousCertificate?.id, previousCertificate],
  ].filter(([id, value]) => id && value));
  const pool = {
    certificate,
    audits: [],
    activationEvents: [],
    outbox: [],
    statusUpdates: [],
    async query(sql, params = []) {
      if (sql.includes("FROM certificate_requests cr") && sql.includes("LEFT JOIN applications")) {
        return {
          rowCount: 1,
          rows: [{
            id: params[0],
            request_status: "REQUESTED",
            application_id: certificate.application_id,
            application_generation: certificate.application_generation,
            application_status: applicationStatus,
            generation_status: generationStatus,
          }],
        };
      }
      if (sql.includes("FROM certificate_versions")) {
        if (/\btrust_bundle_path\b/.test(sql) && !/NULL::text\s+AS\s+trust_bundle_path/i.test(sql)) {
          const error = new Error("column certificate_versions.trust_bundle_path does not exist");
          error.code = "42703";
          throw error;
        }
        const row = certificates.get(params[0]);
        return row
          ? { rowCount: 1, rows: [{ ...row, trust_bundle_path: row.trust_bundle_path ?? null }] }
          : { rowCount: 0, rows: [] };
      }
      if (sql.includes("FROM applications") && sql.includes("current_generation")) {
        const applicationId = certificate?.application_id ?? previousCertificate?.application_id;
        return applicationId && params[0] === applicationId && currentGeneration !== undefined && currentGeneration !== null
          ? { rowCount: 1, rows: [{ current_generation: currentGeneration }] }
          : { rowCount: 0, rows: [] };
      }
      if (sql.includes("UPDATE certificate_versions") && sql.includes("SET status = 'RETIRED_AFTER_RENEWAL'")) {
        const row = certificates.get(params[0]);
        if (!row || !["ISSUED", "DEPLOYED", "RETIRED_AFTER_RENEWAL"].includes(row.status)) {
          return { rowCount: 0, rows: [] };
        }
        row.status = "RETIRED_AFTER_RENEWAL";
        pool.statusUpdates.push({ id: params[0], status: "RETIRED_AFTER_RENEWAL" });
        return { rowCount: 1, rows: [] };
      }
      if (sql.includes("UPDATE certificate_versions") && sql.includes("SET status = 'DEPLOYED'")) {
        const row = certificates.get(params[0]);
        if (!row || !["ISSUED", "DEPLOYED"].includes(row.status)) {
          return { rowCount: 0, rows: [] };
        }
        row.status = "DEPLOYED";
        pool.statusUpdates.push({ id: params[0], status: "DEPLOYED" });
        return { rowCount: 1, rows: [] };
      }
      if (sql.includes("INSERT INTO application_activation_events")) {
        pool.activationEvents.push({
          application_id: params[0],
          generation: params[1],
          event_type: sql.includes("'certificate_waiting_dns'") ? "certificate_waiting_dns" : "application_activation",
          status: sql.includes("'CERTIFICATE_WAITING_DNS'") ? "CERTIFICATE_WAITING_DNS" : params[2],
          evidence: sql.includes("'CERTIFICATE_WAITING_DNS'") ? params[2] : params[3],
          correlation_id: sql.includes("'CERTIFICATE_WAITING_DNS'") ? params[3] : params[4],
        });
        return { rowCount: 1, rows: [] };
      }
      if (sql.includes("INSERT INTO audit_events")) {
        const match = sql.match(/VALUES \('([^']+)'/);
        pool.audits.push({
          action: match?.[1],
          correlation_id: params[0],
          application_id: params[1],
          details: params[2],
        });
        return { rowCount: 1, rows: [] };
      }
      if (sql.includes("INSERT INTO outbox_events")) {
        pool.outbox.push({ topic: params[0], aggregate_id: params[1], payload: params[2] });
        return { rowCount: 1, rows: [] };
      }
      return { rowCount: 0, rows: [] };
    },
  };
  return pool;
}
