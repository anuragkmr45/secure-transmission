#!/usr/bin/env node
import { request } from "node:http";

const apiPort = Number(process.env.HEXSHIELD_COMPOSE_API_PORT ?? 18080);
const fixturePort = Number(process.env.HEXSHIELD_HEXDNS_FIXTURE_PORT ?? 18081);
const smokeId = process.env.HEXSHIELD_CP2_SMOKE_ID ?? "cp2-real-issuance";
const domain = "app.hexshield.test";

function httpJson(port, method, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = body ? Buffer.from(JSON.stringify(body)) : undefined;
    const req = request({
      method,
      port,
      path,
      headers: {
        "content-type": "application/json",
        "content-length": payload?.length ?? 0,
        ...headers,
      },
    }, async (res) => {
      const chunks = [];
      for await (const chunk of res) {
        chunks.push(chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8");
      resolve({ statusCode: res.statusCode, body: text ? JSON.parse(text) : {} });
    });
    req.on("error", reject);
    if (payload) {
      req.write(payload);
    }
    req.end();
  });
}

function httpText(port, path) {
  return new Promise((resolve, reject) => {
    const req = request({ method: "GET", port, path }, async (res) => {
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

async function waitForIssued() {
  const deadline = Date.now() + Number(process.env.HEXSHIELD_CP2_SMOKE_TIMEOUT_MS ?? 90000);
  let last;
  while (Date.now() < deadline) {
    last = await httpJson(apiPort, "GET", "/api/v1/certificates");
    const certificate = last.body.certificates?.find((item) => item.application_domain === domain);
    if (certificate?.lifecycle_status === "ISSUED" && certificate.certificate_id) {
      return { response: last, certificate };
    }
    await new Promise((resolve) => setTimeout(resolve, 2000));
  }
  return { response: last, certificate: null };
}

const ready = await httpJson(apiPort, "GET", "/readyz");
const input = {
  domain,
  environment: "dev",
  site: "lab",
  gateway_cluster: "gateway-a",
  backend_identity: "backend.hexshield.test",
  backend_url: "https://backend.hexshield.test:9443",
};
const appHeaders = {
  "Idempotency-Key": `${smokeId}-register-app`,
  "X-Correlation-Id": `${smokeId}-register`,
};
const registered = await httpJson(apiPort, "POST", "/api/v1/applications", input, appHeaders);
const app = registered.body.application;
const certificateHeaders = {
  "Idempotency-Key": `${smokeId}-gateway-cert`,
  "X-Correlation-Id": `${smokeId}-cert`,
};
const requested = await httpJson(apiPort, "POST", `/api/v1/applications/${app.id}/certificates`, {
  profile_id: "gateway-server",
  identity_id: domain,
}, certificateHeaders);
const replayed = await httpJson(apiPort, "POST", `/api/v1/applications/${app.id}/certificates`, {
  profile_id: "gateway-server",
  identity_id: domain,
}, certificateHeaders);
const invalidProfile = await httpJson(apiPort, "POST", `/api/v1/applications/${app.id}/certificates`, {
  profile_id: "unsupported-profile",
  identity_id: domain,
}, {
  "Idempotency-Key": `${smokeId}-invalid-profile`,
  "X-Correlation-Id": `${smokeId}-invalid-profile`,
});
const issued = await waitForIssued();
const operations = await httpJson(apiPort, "GET", "/api/v1/operations/summary");
const dashboard = await httpText(apiPort, "/dashboard");
const fixture = await httpJson(fixturePort, "GET", "/api/v1/integrations/acme-dns01/snapshot");

const ok = ready.statusCode === 200 &&
  registered.statusCode === 201 &&
  requested.statusCode === 202 &&
  replayed.statusCode === 202 &&
  replayed.body.certificate_request?.id === requested.body.certificate_request?.id &&
  invalidProfile.statusCode === 400 &&
  issued.certificate?.lifecycle_status === "ISSUED" &&
  operations.body.operations.certificate_versions >= 1 &&
  dashboard.statusCode === 200 &&
  dashboard.body.includes("Certificate issued") &&
  fixture.body.records.length === 0;

console.log(JSON.stringify({
  ok,
  ready_status: ready.statusCode,
  registered_status: registered.statusCode,
  requested_status: requested.statusCode,
  replayed_status: replayed.statusCode,
  replayed_same_request: replayed.body.certificate_request?.id === requested.body.certificate_request?.id,
  invalid_profile_status: invalidProfile.statusCode,
  certificate_request_id: requested.body.certificate_request?.id,
  certificate_id: issued.certificate?.certificate_id,
  certificate_status: issued.certificate?.lifecycle_status,
  issuer: issued.certificate?.issuer,
  serial_present: Boolean(issued.certificate?.serial_number),
  fingerprint_present: Boolean(issued.certificate?.fingerprint),
  operations: operations.body.operations,
  dashboard_status: dashboard.statusCode,
  fixture_records_after_cleanup: fixture.body.records.length,
}, null, 2));

process.exitCode = ok ? 0 : 1;
