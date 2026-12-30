#!/usr/bin/env node
import { request } from "node:http";
import { controlJson, loadControlTls } from "./control-client.mjs";

const apiPort = Number(process.env.HEXSHIELD_COMPOSE_API_PORT ?? 18080);
const sdsPort = Number(process.env.HEXSHIELD_SDS_STATE_PORT ?? 18085);
const smokeId = process.env.HEXSHIELD_CP3_MANUAL_DNS_SMOKE_ID ?? "cp3-manual-dns";
const domain = "app.hexshield.test";
const gatewayTarget = "gateway-a.hexshield.test";
const backendIdentity = "backend.hexshield.test";
const controlTls = await loadControlTls();

function httpJson(method, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = body ? Buffer.from(JSON.stringify(body)) : undefined;
    const req = request({
      method,
      hostname: "127.0.0.1",
      port: apiPort,
      path,
      headers: {
        "content-type": "application/json",
        "content-length": payload?.length ?? 0,
        ...headers,
      },
      timeout: 3000,
    }, async (res) => {
      const chunks = [];
      for await (const chunk of res) {
        chunks.push(chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8");
      resolve({ statusCode: res.statusCode, body: text ? JSON.parse(text) : {} });
    });
    req.on("timeout", () => {
      req.destroy();
      reject(new Error("manual DNS smoke API timeout"));
    });
    req.on("error", reject);
    if (payload) {
      req.write(payload);
    }
    req.end();
  });
}

function httpText(path) {
  return new Promise((resolve, reject) => {
    const req = request({ method: "GET", hostname: "127.0.0.1", port: apiPort, path }, async (res) => {
      const chunks = [];
      for await (const chunk of res) {
        chunks.push(chunk);
      }
      resolve({ statusCode: res.statusCode, body: Buffer.concat(chunks).toString("utf8") });
    });
    req.on("error", reject);
    req.end();
  });
}

const ready = await httpJson("GET", "/readyz");
const registered = await httpJson("POST", "/api/v1/applications", {
  domain,
  environment: "dev",
  site: "lab",
  gateway_cluster: "gateway-a",
  backend_identity: backendIdentity,
  backend_url: "https://backend.hexshield.test:9443",
}, {
  "Idempotency-Key": `${smokeId}-register-app`,
  "X-Correlation-Id": `${smokeId}-register`,
});
const app = registered.body.application;
const certificateRequested = app
  ? await httpJson("POST", `/api/v1/applications/${app.id}/certificates`, {}, {
    "Idempotency-Key": `${smokeId}-request-certificate`,
    "X-Correlation-Id": `${smokeId}-certificate`,
  })
  : null;
const issuedCertificate = app ? await waitForIssuedCertificate(app.id) : null;
const certificateLoaded = issuedCertificate
  ? await controlJson({
    method: "POST",
    path: "/rotate-renewed-certificate",
    port: sdsPort,
    servername: "sds.hexshield.test",
    tls: controlTls,
    body: {
      certificate_version: {
        id: issuedCertificate.certificate_id,
        status: "ISSUED",
        serial_number: issuedCertificate.serial_number,
        certificate_pem_path: "/var/lib/hexshield/pki/live/app.hexshield.test/gateway-server.crt",
        key_reference: "file:/var/lib/hexshield/pki/live/app.hexshield.test/gateway-server.key",
      },
    },
  })
  : null;

const rejectedBackendTarget = app
  ? await httpJson("POST", `/api/v1/applications/${app.id}/dns/manual-request`, {
    target: backendIdentity,
  }, {
    "Idempotency-Key": `${smokeId}-manual-dns-reject-backend`,
    "X-Correlation-Id": `${smokeId}-manual-dns-reject-backend`,
  })
  : null;
const requested = app
  ? await httpJson("POST", `/api/v1/applications/${app.id}/dns/manual-request`, {}, {
    "Idempotency-Key": `${smokeId}-manual-dns-request`,
    "X-Correlation-Id": `${smokeId}-manual-dns-request`,
  })
  : null;
const rejectedObservation = app
  ? await httpJson("POST", `/api/v1/applications/${app.id}/dns/manual-observations`, {
    fqdn: domain,
    record_type: "CNAME",
    values: [backendIdentity],
    authoritative: true,
  }, {
    "Idempotency-Key": `${smokeId}-manual-dns-observe-bad`,
    "X-Correlation-Id": `${smokeId}-manual-dns-observe-bad`,
  })
  : null;
const observed = app
  ? await httpJson("POST", `/api/v1/applications/${app.id}/dns/manual-observations`, {
    fqdn: domain,
    record_type: "CNAME",
    values: [gatewayTarget],
    authoritative: true,
  }, {
    "Idempotency-Key": `${smokeId}-manual-dns-observe-good`,
    "X-Correlation-Id": `${smokeId}-manual-dns-observe-good`,
  })
  : null;
const activation = app ? await httpJson("GET", `/api/v1/applications/${app.id}/activation`) : null;
const dashboard = await httpText("/dashboard");

const requestBody = requested?.body.dns_request;
const observationBody = observed?.body.dns_observation;
const activationBody = activation?.body.activation;
const timeline = activationBody?.timeline ?? [];
const ok = ready.statusCode === 200 &&
  registered.statusCode === 201 &&
  certificateRequested?.statusCode === 202 &&
  issuedCertificate?.lifecycle_status === "ISSUED" &&
  certificateLoaded?.statusCode === 202 &&
  certificateLoaded.body.serial_number === issuedCertificate.serial_number &&
  rejectedBackendTarget?.statusCode === 400 &&
  requested?.statusCode === 202 &&
  requestBody?.mode === "MANUAL_DNS_WITH_INDEPENDENT_VERIFICATION" &&
  requestBody?.status === "DNS_MANUAL_ACTION_REQUIRED" &&
  requestBody?.rrset?.[0]?.name === domain &&
  requestBody?.rrset?.[0]?.value === gatewayTarget &&
  requestBody?.limitations?.some((item) => item.includes("did not deploy")) &&
  rejectedObservation?.statusCode === 422 &&
  rejectedObservation.body.dns_observation?.failures?.includes("backend_target_observed") &&
  observed?.statusCode === 202 &&
  observationBody?.status === "DNS_OBSERVED" &&
  activationBody?.status === "DNS_OBSERVED" &&
  timeline.some((event) => event.status === "DNS_MANUAL_ACTION_REQUIRED") &&
  timeline.some((event) => event.status === "DNS_OBSERVED") &&
  dashboard.statusCode === 200 &&
  dashboard.body.includes("DNS action required") &&
  dashboard.body.includes("DNS verified");

console.log(JSON.stringify({
  ok,
  ready_status: ready.statusCode,
  registered_status: registered.statusCode,
  certificate_request_status: certificateRequested?.statusCode ?? null,
  certificate_lifecycle_status: issuedCertificate?.lifecycle_status ?? null,
  certificate_serial_present: Boolean(issuedCertificate?.serial_number),
  certificate_sds_status: certificateLoaded?.statusCode ?? null,
  certificate_sds_version: certificateLoaded?.body.version ?? null,
  rejected_backend_target_status: rejectedBackendTarget?.statusCode ?? null,
  manual_dns_request_status: requested?.statusCode ?? null,
  request_state: requestBody?.status ?? null,
  request_mode: requestBody?.mode ?? null,
  request_record_type: requestBody?.record_type ?? null,
  request_target: requestBody?.target ?? null,
  rejected_observation_status: rejectedObservation?.statusCode ?? null,
  rejected_observation_failures: rejectedObservation?.body.dns_observation?.failures ?? [],
  observed_status: observed?.statusCode ?? null,
  observation_state: observationBody?.status ?? null,
  activation_status: activationBody?.status ?? null,
  timeline_events: timeline.length,
  dashboard_status: dashboard.statusCode,
  dashboard_manual_dns_visible: dashboard.body.includes("DNS action required") && dashboard.body.includes("DNS verified"),
}, null, 2));

process.exitCode = ok ? 0 : 1;

async function waitForIssuedCertificate(applicationId) {
  const deadline = Date.now() + 45000;
  let last = null;
  while (Date.now() < deadline) {
    const response = await httpJson("GET", "/api/v1/certificates");
    last = response.body.certificates?.find((certificate) => certificate.application_id === applicationId) ?? null;
    if (last?.lifecycle_status === "ISSUED") {
      return last;
    }
    if (last?.lifecycle_status === "FAILED") {
      return last;
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  return last;
}
