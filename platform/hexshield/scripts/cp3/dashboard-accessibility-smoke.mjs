#!/usr/bin/env node
import http from "node:http";

import { createServer } from "../../services/api/server.js";

const requiredNav = [
  "Overview",
  "Applications",
  "Certificates",
  "Gateways",
  "Access Policies",
  "Users and Devices",
  "Operations",
  "Audit",
  "Settings",
];
const requiredManualDnsLabels = [
  "Zone",
  "FQDN",
  "Record type",
  "Complete RRset",
  "TTL",
  "Expected gateway/VIP",
  "Application generation",
  "Correlation ID",
];
const requiredTechnicalLabels = [
  "Gateway configuration accepted",
  "Certificate loaded",
  "Backend identity verified",
  "Technical evidence",
];

const fixtureMode = process.env.HEXSHIELD_DASHBOARD_FIXTURE === "true";
const serveMode = process.argv.includes("--serve");
const port = Number(process.env.HEXSHIELD_DASHBOARD_PORT ?? process.env.HEXSHIELD_COMPOSE_API_PORT ?? 18080);

let server;
let baseUrl = process.env.HEXSHIELD_DASHBOARD_URL ?? `http://127.0.0.1:${port}`;

if (fixtureMode) {
  server = await createServer({
    pool: createDashboardFixturePool(),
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
    const result = evaluateDashboard(dashboard);
    console.log(JSON.stringify({
      ok: result.ok,
      mode: fixtureMode ? "TEST_FIXTURE_ONLY" : "LIVE_OR_DOCKER_RUNTIME",
      classification: fixtureMode ? "FIXTURE_BROWSER_ACCESSIBILITY_SMOKE" : "RUNTIME_DASHBOARD_ACCESSIBILITY_SMOKE",
      qa_status: "QA_PENDING",
      qa_full_claimed: false,
      contains_fixture_evidence: fixtureMode,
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

function evaluateDashboard(dashboard) {
  const body = dashboard.body;
  const ids = [...body.matchAll(/\sid="([^"]+)"/g)].map((match) => match[1]);
  const duplicateIds = ids.filter((id, index) => ids.indexOf(id) !== index);
  const checks = {
    status_ok: dashboard.statusCode === 200,
    html_content_type: String(dashboard.headers["content-type"] ?? "").includes("text/html"),
    primary_nav_label: body.includes('<nav aria-label="Primary">'),
    required_navigation: requiredNav.every((label) => body.includes(`>${label}<`) || body.includes(`>${label}`)),
    required_sections: ["overview", "applications", "certificates", "gateways", "access-policies", "users-devices", "operations", "audit", "settings"].every((id) => body.includes(`id="${id}"`)),
    table_labels: ["Applications", "Activation Timeline", "Activation Summary", "Certificate Center"].every((label) => body.includes(`aria-label="${label}"`)),
    manual_dns_labels: requiredManualDnsLabels.every((label) => body.includes(label)),
    manual_dns_disclosure: body.includes("DNS was manually applied and independently verified") && body.includes("It was not automatically deployed by HexShield"),
    technical_detail_labels: requiredTechnicalLabels.every((label) => body.includes(label)),
    visible_status_text: ["DNS action required", "DNS verified", "External verification passed", "Active"].every((label) => body.includes(label)),
    focus_visible_style: body.includes(":focus-visible"),
    responsive_rule_present: body.includes("@media (max-width: 760px)"),
    no_duplicate_ids: duplicateIds.length === 0,
    no_secret_markers: !/PRIVATE KEY|Authorization|Bearer|raw DNS-01|password/i.test(body),
  };
  const failures = Object.entries(checks)
    .filter(([, ok]) => ok !== true)
    .map(([check]) => check);
  if (duplicateIds.length > 0) {
    failures.push(`duplicate_ids:${[...new Set(duplicateIds)].join(",")}`);
  }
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
      reject(new Error("dashboard accessibility smoke timeout"));
    });
    request.on("error", reject);
    request.end();
  });
}

function createDashboardFixturePool() {
  const now = new Date("2026-07-24T00:00:00.000Z").toISOString();
  const app = {
    id: "app-1",
    domain: "app.hexshield.test",
    environment: "dev",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_identity: "backend.hexshield.test",
    backend_url: "https://backend.hexshield.test:9443",
    status: "ACTIVE",
    current_generation: 1,
    last_probe_at: now,
    last_probe_status: "PASS",
    last_probe_summary: probeEvidence(),
    created_at: now,
    updated_at: now,
  };
  const manualRequest = {
    mode: "MANUAL_DNS_WITH_INDEPENDENT_VERIFICATION",
    status: "DNS_MANUAL_ACTION_REQUIRED",
    provider: "HexDNS",
    zone: "hexshield.test",
    fqdn: "app.hexshield.test",
    record_type: "CNAME",
    ttl: 60,
    target: "gateway-a.hexshield.test",
    rrset: [{ type: "CNAME", name: "app.hexshield.test", value: "gateway-a.hexshield.test", ttl: 60 }],
    operator_instruction: "Create or update app.hexshield.test CNAME gateway-a.hexshield.test with TTL 60 in HexDNS, then run independent DNS verification.",
    limitations: [
      "HexShield did not deploy this application DNS record through the HexDNS API",
      "HexDNS application-record live automation requires an approved endpoint, scoped token_file custody, trust material, and authoritative evidence before it can replace manual DNS",
    ],
  };
  const events = [
    {
      id: "event-1",
      application_id: app.id,
      generation: 1,
      event_type: "manual_dns_request",
      status: "DNS_MANUAL_ACTION_REQUIRED",
      evidence: manualRequest,
      correlation_id: "cp3f-dashboard-fixture-request",
      created_at: now,
    },
    {
      id: "event-2",
      application_id: app.id,
      generation: 1,
      event_type: "manual_dns_observation",
      status: "DNS_OBSERVED",
      evidence: {
        mode: "MANUAL_DNS_WITH_INDEPENDENT_VERIFICATION",
        request: manualRequest,
        observation: {
          fqdn: "app.hexshield.test",
          record_type: "CNAME",
          values: ["gateway-a.hexshield.test"],
          authoritative: true,
        },
        result: "PASS",
        failures: [],
        limitation: "authoritative DNS observation is evidence for manual onboarding, not HexDNS application-record API deployment",
      },
      correlation_id: "cp3f-dashboard-fixture-observed",
      created_at: now,
    },
    {
      id: "event-3",
      application_id: app.id,
      generation: 1,
      event_type: "independent_probe",
      status: "EXTERNAL_PROBE_PASSED",
      evidence: probeEvidence(),
      correlation_id: "cp3f-dashboard-fixture-probe",
      created_at: now,
    },
    {
      id: "event-4",
      application_id: app.id,
      generation: 1,
      event_type: "application_activation",
      status: "ACTIVE",
      evidence: probeEvidence(),
      correlation_id: "cp3f-dashboard-fixture-active",
      created_at: now,
    },
  ];

  return {
    async query(sql, params = []) {
      if (sql.includes("SELECT *") && sql.includes("FROM applications") && sql.includes("ORDER BY created_at DESC")) {
        return { rowCount: 1, rows: [app] };
      }
      if (sql.includes("SELECT id FROM applications ORDER BY created_at DESC")) {
        return { rowCount: 1, rows: [{ id: app.id }] };
      }
      if (sql.includes("SELECT * FROM applications WHERE id = $1")) {
        return params[0] === app.id ? { rowCount: 1, rows: [app] } : { rowCount: 0, rows: [] };
      }
      if (sql.includes("FROM certificate_requests")) {
        return {
          rowCount: 1,
          rows: [{
            id: "cert-request-1",
            application_id: app.id,
            application_domain: app.domain,
            application_generation: 1,
            profile_id: "gateway-server",
            identity_id: app.domain,
            subject: app.domain,
            status: "ISSUED",
            certificate_id: "cert-version-1",
            issuer_id: "hexshield-lab-ca",
            serial_number: "01",
            fingerprint: "sha256-fingerprint",
            not_before: now,
            not_after: "2026-12-31T00:00:00.000Z",
            certificate_status: "ISSUED",
            issued_at: now,
            trust_bundle_version: "gateway-a-trust-v1",
            updated_at: now,
          }],
        };
      }
      if (sql.includes("FROM application_activation_events")) {
        const applicationIds = Array.isArray(params[0]) ? params[0] : [params[0]];
        const rows = events.filter((event) => applicationIds.includes(event.application_id));
        return { rowCount: rows.length, rows };
      }
      return { rowCount: 0, rows: [] };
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
