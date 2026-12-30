#!/usr/bin/env node
import http from "node:http";

import { createServer } from "../../services/api/server.js";

const fixtureMode = process.env.HEXSHIELD_DASHBOARD_FIXTURE === "true";
const serveMode = process.argv.includes("--serve");
const port = Number(process.env.HEXSHIELD_DASHBOARD_PORT ?? process.env.HEXSHIELD_COMPOSE_API_PORT ?? 18080);

let server;
let baseUrl = process.env.HEXSHIELD_DASHBOARD_URL ?? `http://127.0.0.1:${port}`;

if (fixtureMode) {
  server = await createServer({
    pool: createWorkflowFixturePool(),
    migrate: false,
    env: fixtureApiEnvironment(),
  });
  await new Promise((resolve) => server.listen(serveMode ? port : 0, "127.0.0.1", resolve));
  const address = server.address();
  baseUrl = `http://127.0.0.1:${address.port}`;
  if (serveMode) {
    console.log(JSON.stringify({
      ok: true,
      mode: "TEST_FIXTURE_ONLY",
      url: `${baseUrl}/dashboard`,
    }, null, 2));
  }
}

function fixtureApiEnvironment() {
  return {
    HEXSHIELD_AUTH_MODE: "disabled",
    HEXSHIELD_AUTH_REQUIRED: "false",
    HEXSHIELD_AUTH_LAB_OPT_OUT: "true",
  };
}

if (!serveMode) {
  try {
    const dashboard = await httpText(`${baseUrl}/dashboard`);
    const result = evaluateWorkflowDashboard(dashboard, fixtureMode);
    console.log(JSON.stringify({
      ok: result.ok,
      mode: fixtureMode ? "TEST_FIXTURE_ONLY" : "LIVE_OR_DOCKER_RUNTIME",
      classification: fixtureMode ? "FIXTURE_DASHBOARD_WORKFLOW_SMOKE" : "RUNTIME_DASHBOARD_WORKFLOW_SMOKE",
      qa_status: "QA_PENDING",
      qa_full_claimed: false,
      contains_fixture_evidence: fixtureMode,
      contains_live_hexdns_evidence: false,
      dashboard_status: dashboard.statusCode,
      checks: result.checks,
      failures: result.failures,
    }, null, 2));
    process.exitCode = result.ok ? 0 : 1;
  } finally {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
  }
}

function evaluateWorkflowDashboard(dashboard, requiresFixtureFailures) {
  const body = dashboard.body;
  const wizardSteps = [
    "Application details",
    "Domain",
    "Gateway",
    "Backend",
    "Certificate",
    "Access rules",
    "Review",
    "Activate",
  ];
  const workflowStates = [
    "Happy path",
    "Invalid input",
    "Resume draft",
    "Manual DNS instructions",
    "DNS verification failure",
    "DNS verification pending",
    "DNS observed",
    "Certificate failure",
    "Certificate loaded",
    "Gateway configured",
    "Gateway NACK",
    "Backend verified",
    "Backend identity failure",
    "Policy loaded",
    "OPA failure",
    "Session expiry",
    "Device revocation",
    "Recovery flow",
  ];
  const fixtureOnlyStates = [
    "app-dns-failed.hexshield.test",
    "app-gateway-nack.hexshield.test",
    "app-backend-failed.hexshield.test",
    "app-opa-failed.hexshield.test",
    "app-device-revoked.hexshield.test",
    "Failure followed by probe or activation evidence",
  ];
  const checks = {
    status_ok: dashboard.statusCode === 200,
    html_content_type: String(dashboard.headers["content-type"] ?? "").includes("text/html"),
    onboarding_section: body.includes('id="application-onboarding"') && body.includes('aria-label="Application onboarding steps"'),
    wizard_steps: wizardSteps.every((label) => body.includes(label)),
    workflow_region: body.includes('aria-label="Operator Workflow States"'),
    workflow_states: workflowStates.every((label) => body.includes(label)),
    manual_dns_wording: body.includes("DNS was manually applied and independently verified") && body.includes("It was not automatically deployed by HexShield"),
    persisted_evidence_labels: ["Certificate loaded serial", "Gateway configuration accepted", "Backend identity verified"].every((label) => body.includes(label)),
    fixture_failure_coverage: requiresFixtureFailures ? fixtureOnlyStates.every((label) => body.includes(label)) : true,
    no_status_by_color_only: body.includes("Active application persisted") &&
      (requiresFixtureFailures ? body.includes("app-gateway-nack.hexshield.test: gateway_config") : body.includes("No gateway NACK persisted")),
    focus_visible_style: body.includes(":focus-visible"),
    responsive_rule_present: body.includes("@media (max-width: 760px)"),
    no_secret_markers: !/PRIVATE KEY|Authorization|Bearer|raw DNS-01|password/i.test(body),
    no_automated_hexdns_claim: !/automatically deployed by HexDNS|live HexDNS proof|production ready/i.test(body),
  };
  const failures = Object.entries(checks)
    .filter(([, ok]) => ok !== true)
    .map(([check]) => check);
  return { ok: failures.length === 0, checks, failures };
}

function httpText(url) {
  return new Promise((resolve, reject) => {
    const request = http.request(url, { method: "GET", timeout: 3000 }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      resolve({
        statusCode: response.statusCode,
        headers: response.headers,
        body: Buffer.concat(chunks).toString("utf8"),
      });
    });
    request.on("timeout", () => {
      request.destroy();
      reject(new Error("dashboard workflow smoke timeout"));
    });
    request.on("error", reject);
    request.end();
  });
}

function createWorkflowFixturePool() {
  const now = new Date("2026-07-24T00:00:00.000Z").toISOString();
  const apps = [
    app("app-active", "app.hexshield.test", "ACTIVE", "PASS", probeEvidence()),
    app("app-draft", "app-draft.hexshield.test", "VALIDATED", null, {}),
    app("app-dns-failed", "app-dns-failed.hexshield.test", "DNS_MANUAL_ACTION_REQUIRED", "FAIL", {}),
    app("app-gateway-nack", "app-gateway-nack.hexshield.test", "VALIDATED", "FAIL", {}),
    app("app-backend-failed", "app-backend-failed.hexshield.test", "VALIDATED", "FAIL", failedProbeEvidence(["backend_mtls_authorized_missing"])),
    app("app-opa-failed", "app-opa-failed.hexshield.test", "VALIDATED", "FAIL", {}),
    app("app-device-revoked", "app-device-revoked.hexshield.test", "VALIDATED", "FAIL", {}),
  ];
  const certificates = [
    certificate("cert-active", "app-active", "app.hexshield.test", "ISSUED", "01", "2026-12-31T00:00:00.000Z"),
    certificate("cert-failed", "app-gateway-nack", "app-gateway-nack.hexshield.test", "FAILED", null, null, "issuer_rejected"),
  ];
  const events = [
    manualDnsRequest(apps[0], "workflow-manual-request"),
    manualDnsObserved(apps[0], "workflow-manual-observed"),
    event(apps[0], "independent_probe", "EXTERNAL_PROBE_PASSED", probeEvidence(), "workflow-probe-pass"),
    event(apps[0], "application_activation", "ACTIVE", probeEvidence(), "workflow-active"),
    event(apps[0], "policy_load", "OPA_BUNDLE_ACCEPTED", { bundle_version: "opa-bundle-v1" }, "workflow-policy-loaded"),
    manualDnsRequest(apps[2], "workflow-dns-failed-request"),
    event(apps[2], "manual_dns_observation", "FAILED", { failure: "authoritative_mismatch" }, "workflow-dns-failed"),
    event(apps[3], "gateway_config", "FAILED", { failure: "GATEWAY_NACK", xds_version: "gateway-a-bad-v1" }, "workflow-gateway-nack"),
    event(apps[4], "independent_probe", "FAILED", failedProbeEvidence(["backend_mtls_authorized_missing"]), "workflow-backend-failed"),
    event(apps[4], "independent_probe", "EXTERNAL_PROBE_PASSED", probeEvidence(), "workflow-backend-recovered"),
    event(apps[5], "policy_load", "FAILED", { failure: "OPA_BUNDLE_REJECTED" }, "workflow-opa-failed"),
    event(apps[6], "session_expired", "SESSION_EXPIRED", { reason: "idle_timeout" }, "workflow-session-expired"),
    event(apps[6], "device_revoked", "REVOKED", { device_id: "device-fixture-1" }, "workflow-device-revoked"),
  ];

  return {
    async query(sql, params = []) {
      if (sql.includes("SELECT *") && sql.includes("FROM applications") && sql.includes("ORDER BY created_at DESC")) {
        return { rowCount: apps.length, rows: apps };
      }
      if (sql.includes("SELECT id FROM applications ORDER BY created_at DESC")) {
        return { rowCount: apps.length, rows: apps.map(({ id }) => ({ id })) };
      }
      if (sql.includes("SELECT * FROM applications WHERE id = $1")) {
        const found = apps.find((candidate) => candidate.id === params[0]);
        return found ? { rowCount: 1, rows: [found] } : { rowCount: 0, rows: [] };
      }
      if (sql.includes("FROM certificate_requests")) {
        return { rowCount: certificates.length, rows: certificates };
      }
      if (sql.includes("FROM application_activation_events")) {
        const applicationIds = Array.isArray(params[0]) ? params[0] : [params[0]];
        const rows = events.filter((candidate) => applicationIds.includes(candidate.application_id));
        return { rowCount: rows.length, rows };
      }
      return { rowCount: 0, rows: [] };
    },
  };

  function app(id, domain, status, probeStatus, probeSummary) {
    return {
      id,
      domain,
      environment: "dev",
      site: "lab",
      gateway_cluster: "gateway-a",
      backend_identity: "backend.hexshield.test",
      backend_url: "https://backend.hexshield.test:9443",
      status,
      current_generation: 1,
      last_probe_at: probeStatus ? now : null,
      last_probe_status: probeStatus,
      last_probe_summary: probeSummary,
      created_at: now,
      updated_at: now,
    };
  }

  function certificate(id, applicationId, domain, status, serial, notAfter, failureCode = null) {
    return {
      id,
      application_id: applicationId,
      application_domain: domain,
      application_generation: 1,
      profile_id: "gateway-server",
      identity_id: domain,
      subject: domain,
      status,
      certificate_id: serial ? `${id}-version` : null,
      issuer_id: serial ? "hexshield-lab-ca" : null,
      serial_number: serial,
      fingerprint: serial ? `sha256-${serial}` : null,
      not_before: serial ? now : null,
      not_after: notAfter,
      certificate_status: status,
      issued_at: serial ? now : null,
      trust_bundle_version: serial ? "gateway-a-trust-v1" : null,
      failure_code: failureCode,
      failure_reason: failureCode ? "redacted fixture certificate failure" : null,
      updated_at: now,
      created_at: now,
    };
  }

  function manualDnsRequest(application, correlationId) {
    return event(application, "manual_dns_request", "DNS_MANUAL_ACTION_REQUIRED", {
      mode: "MANUAL_DNS_WITH_INDEPENDENT_VERIFICATION",
      status: "DNS_MANUAL_ACTION_REQUIRED",
      provider: "HexDNS",
      zone: "hexshield.test",
      fqdn: application.domain,
      record_type: "CNAME",
      ttl: 60,
      target: "gateway-a.hexshield.test",
      rrset: [{ type: "CNAME", name: application.domain, value: "gateway-a.hexshield.test", ttl: 60 }],
    }, correlationId);
  }

  function manualDnsObserved(application, correlationId) {
    return event(application, "manual_dns_observation", "DNS_OBSERVED", {
      mode: "MANUAL_DNS_WITH_INDEPENDENT_VERIFICATION",
      observation: {
        fqdn: application.domain,
        record_type: "CNAME",
        values: ["gateway-a.hexshield.test"],
        authoritative: true,
      },
    }, correlationId);
  }

  function event(application, eventType, status, evidence, correlationId) {
    return {
      id: `${application.id}-${eventType}-${correlationId}`,
      application_id: application.id,
      generation: application.current_generation,
      event_type: eventType,
      status,
      evidence,
      correlation_id: correlationId,
      created_at: now,
    };
  }
}

function failedProbeEvidence(failures) {
  return {
    ...probeEvidence(),
    result: "FAIL",
    failures,
    checks: {
      ...probeEvidence().checks,
      backend_mtls_authorized: false,
    },
  };
}

function probeEvidence() {
  return {
    result: "PASS",
    application_domain: "app.hexshield.test",
    generation: 1,
    status_code: 200,
    backend_service: "hexshield-test-backend",
    backend_client_subject: "gateway-a.hexshield.test",
    gateway_certificate: {
      serial_number: "01",
      fingerprint256: "sha256-fingerprint",
      subject_alt_name: "DNS:app.hexshield.test",
      valid_to: "2026-12-31T00:00:00.000Z",
    },
    xds: {
      version: "gateway-a-v1",
      listener_ack_version: "gateway-a-v1",
      route_ack_version: "gateway-a-v1",
      cluster_ack_version: "gateway-a-v1",
      endpoint_ack_version: "gateway-a-v1",
    },
    sds: {
      gateway_secret_version: "gateway-a-sds-v1",
      trust_bundle_version: "gateway-a-trust-v1",
    },
    checks: {
      tls_ok: true,
      certificate_chain_ok: true,
      certificate_san_ok: true,
      certificate_not_expired: true,
      exact_sni_authority_ok: true,
      backend_mtls_authorized: true,
      identity_headers_sanitized: true,
      xds_generation_ok: true,
      sds_secret_version_ok: true,
    },
    failures: [],
  };
}
