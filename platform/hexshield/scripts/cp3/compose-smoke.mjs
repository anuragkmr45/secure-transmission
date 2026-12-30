#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import { loadControlTls } from "./control-client.mjs";

const gatewayPort = Number(process.env.HEXSHIELD_GATEWAY_PORT ?? 19443);
const backendDirectPort = Number(process.env.HEXSHIELD_DIRECT_BACKEND_PORT ?? 18082);
const xdsPort = Number(process.env.HEXSHIELD_XDS_PORT ?? 18083);
const caPath = process.env.HEXSHIELD_CP3_ROOT_CA;
const domain = "app.hexshield.test";

if (!caPath) {
  console.error("HEXSHIELD_CP3_ROOT_CA is required");
  process.exit(1);
}

const ca = await readFile(caPath, "utf8");
const controlTls = await loadControlTls();

function httpsGateway({ servername = domain, host = domain, path = "/" } = {}) {
  return new Promise((resolve, reject) => {
    const request = https.request({
      method: "GET",
      hostname: "127.0.0.1",
      port: gatewayPort,
      path,
      servername,
      ca,
      headers: {
        host,
      },
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8");
      let body = text;
      try {
        body = JSON.parse(text);
      } catch {
        // Keep Envoy error bodies as text for negative-path assertions.
      }
      resolve({ statusCode: response.statusCode, body });
    });
    request.on("error", reject);
    request.end();
  });
}

async function expectTlsFailure(input) {
  try {
    await httpsGateway(input);
    return false;
  } catch {
    return true;
  }
}

function directBackendBlocked() {
  return new Promise((resolve) => {
    const request = http.request({
      method: "GET",
      hostname: "127.0.0.1",
      port: backendDirectPort,
      path: "/",
      timeout: 1500,
    }, () => resolve(false));
    request.on("timeout", () => {
      request.destroy();
      resolve(true);
    });
    request.on("error", () => resolve(true));
    request.end();
  });
}

function fetchXdsState() {
  return new Promise((resolve, reject) => {
    const request = https.request({
      method: "GET",
      hostname: "127.0.0.1",
      port: xdsPort,
      path: "/state",
      servername: "xds.hexshield.test",
      ca,
      cert: controlTls.cert,
      key: controlTls.key,
      timeout: 1500,
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
    });
    request.on("timeout", () => {
      request.destroy();
      reject(new Error("xds state timeout"));
    });
    request.on("error", reject);
    request.end();
  });
}

async function waitForXdsServed() {
  const deadline = Date.now() + 8000;
  let last = null;
  while (Date.now() < deadline) {
    last = await fetchXdsState();
    const resources = last.resources ?? {};
    if (["listeners", "routes", "clusters", "endpoints"].every((kind) => resources[kind]?.last_served_version === "gateway-a-v1" && resources[kind]?.requests > 0 && !resources[kind]?.last_nack_version)) {
      return last;
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  return last;
}

const accepted = await httpsGateway({ path: "/through-envoy" });
const wrongHost = await httpsGateway({ host: "backend.hexshield.test" });
const rawIpHost = await httpsGateway({ host: "127.0.0.1" });
const suffixHost = await httpsGateway({ host: "app.hexshield.test.evil" });
const wrongSniRejected = await expectTlsFailure({ servername: "wrong.hexshield.test", host: domain });
const missingSniRejected = await expectTlsFailure({ servername: "", host: domain });
const directBackend = await directBackendBlocked();
const xdsState = await waitForXdsServed();
const xdsResources = xdsState?.resources ?? {};
const xdsServed = ["listeners", "routes", "clusters", "endpoints"].every((kind) => xdsResources[kind]?.last_served_version === "gateway-a-v1" && xdsResources[kind]?.requests > 0 && !xdsResources[kind]?.last_nack_version);
const xdsAuthenticated = ["listeners", "routes", "clusters", "endpoints"].every((kind) => xdsResources[kind]?.authenticated_requests > 0 && xdsResources[kind]?.last_authenticated_identity === "gateway-a.hexshield.test");

const ok = accepted.statusCode === 200 &&
  accepted.body.service === "hexshield-test-backend" &&
  accepted.body.host === domain &&
  accepted.body.client_authorized === true &&
  accepted.body.client_subject === "gateway-a.hexshield.test" &&
  accepted.body.client_cert_header_present === false &&
  accepted.body.policy_authorized === true &&
  wrongHost.statusCode === 404 &&
  rawIpHost.statusCode === 404 &&
  suffixHost.statusCode === 404 &&
  wrongSniRejected &&
  missingSniRejected &&
  directBackend &&
  xdsServed &&
  xdsAuthenticated;

console.log(JSON.stringify({
  ok,
  accepted_status: accepted.statusCode,
  backend_service: accepted.body.service,
  accepted_host: accepted.body.host,
  backend_mtls_authorized: accepted.body.client_authorized === true,
  backend_client_subject: accepted.body.client_subject,
  access_policy_authorized: accepted.body.policy_authorized === true,
  xds_dynamic_served: xdsServed,
  xds_authenticated: xdsAuthenticated,
  xds_listener_requests: xdsResources.listeners?.requests ?? 0,
  xds_route_requests: xdsResources.routes?.requests ?? 0,
  xds_cluster_requests: xdsResources.clusters?.requests ?? 0,
  xds_endpoint_requests: xdsResources.endpoints?.requests ?? 0,
  xds_listener_version: xdsResources.listeners?.last_served_version ?? null,
  xds_route_version: xdsResources.routes?.last_served_version ?? null,
  xds_cluster_version: xdsResources.clusters?.last_served_version ?? null,
  xds_endpoint_version: xdsResources.endpoints?.last_served_version ?? null,
  identity_headers_sanitized: accepted.body.client_cert_header_present === false,
  wrong_host_status: wrongHost.statusCode,
  raw_ip_host_status: rawIpHost.statusCode,
  suffix_host_status: suffixHost.statusCode,
  wrong_sni_rejected: wrongSniRejected,
  missing_sni_rejected: missingSniRejected,
  direct_backend_blocked: directBackend,
}, null, 2));

process.exitCode = ok ? 0 : 1;
