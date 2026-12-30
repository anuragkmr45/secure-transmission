#!/usr/bin/env node
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import { promisify } from "node:util";

import { requireHexshieldComposeProject } from "../qa/docker-projects.mjs";

const execFileAsync = promisify(execFile);

const gatewayPort = Number(process.env.HEXSHIELD_GATEWAY_PORT ?? 19443);
const backendDirectPort = Number(process.env.HEXSHIELD_DIRECT_BACKEND_PORT ?? 18082);
const xdsPort = Number(process.env.HEXSHIELD_XDS_PORT ?? 18083);
const sdsPort = Number(process.env.HEXSHIELD_SDS_STATE_PORT ?? 18085);
const caPath = process.env.HEXSHIELD_CP3_ROOT_CA;
const projectName = requireHexshieldComposeProject(process.env.HEXSHIELD_COMPOSE_PROJECT ?? "hexshield-cp3");
const domain = "app.hexshield.test";
const composeFile = new URL("../../deploy/compose/docker-compose.yml", import.meta.url).pathname;

if (!caPath) {
  console.error("HEXSHIELD_CP3_ROOT_CA is required");
  process.exit(1);
}

const ca = await readFile(caPath, "utf8");

function httpsGateway({ servername = domain, host = domain, path = "/" } = {}) {
  return new Promise((resolve, reject) => {
    const request = https.request({
      method: "GET",
      hostname: "127.0.0.1",
      port: gatewayPort,
      path,
      servername,
      ca,
      agent: false,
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
      const certificate = response.socket.getPeerCertificate();
      resolve({
        statusCode: response.statusCode,
        serialNumber: certificate?.serialNumber ?? null,
        body,
      });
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

function httpEndpointUnavailable({ port, path = "/state" }) {
  return new Promise((resolve) => {
    const request = http.request({
      method: "GET",
      hostname: "127.0.0.1",
      port,
      path,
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

async function stopControlPlane() {
  await execFileAsync("docker", [
    "compose",
    "-f",
    composeFile,
    "-p",
    projectName,
    "--profile",
    "pki",
    "--profile",
    "gateway",
    "stop",
    "hexshield-xds",
    "hexshield-sds",
  ], {
    env: {
      ...process.env,
      HEXSHIELD_DB_SECRET: process.env.HEXSHIELD_DB_SECRET ?? "local-dev-only",
      HEXSHIELD_CP2_ISSUANCE_ENABLED: process.env.HEXSHIELD_CP2_ISSUANCE_ENABLED ?? "true",
    },
    maxBuffer: 1024 * 1024,
  });
}

const before = await httpsGateway({ path: "/outage-before" });
await stopControlPlane();
const xdsUnavailable = await httpEndpointUnavailable({ port: xdsPort });
const sdsUnavailable = await httpEndpointUnavailable({ port: sdsPort });
const after = await httpsGateway({ path: "/outage-after" });
const wrongHost = await httpsGateway({ host: "backend.hexshield.test", path: "/outage-wrong-host" });
const rawIpHost = await httpsGateway({ host: "127.0.0.1", path: "/outage-raw-ip-host" });
const suffixHost = await httpsGateway({ host: "app.hexshield.test.evil", path: "/outage-suffix-host" });
const wrongSniRejected = await expectTlsFailure({ servername: "wrong.hexshield.test", host: domain, path: "/outage-wrong-sni" });
const missingSniRejected = await expectTlsFailure({ servername: "", host: domain, path: "/outage-missing-sni" });
const directBackend = await directBackendBlocked();

const beforeOk = before.statusCode === 200 &&
  before.body.service === "hexshield-test-backend" &&
  before.body.client_authorized === true &&
  before.body.client_subject === "gateway-a.hexshield.test" &&
  before.body.client_cert_header_present === false &&
  before.body.policy_authorized === true;
const afterOk = after.statusCode === 200 &&
  after.body.service === "hexshield-test-backend" &&
  after.body.client_authorized === true &&
  after.body.client_subject === "gateway-a.hexshield.test" &&
  after.body.client_cert_header_present === false &&
  after.body.policy_authorized === true;
const serialRetained = Boolean(before.serialNumber) &&
  Boolean(after.serialNumber) &&
  before.serialNumber === after.serialNumber;

const ok = beforeOk &&
  xdsUnavailable &&
  sdsUnavailable &&
  afterOk &&
  serialRetained &&
  wrongHost.statusCode === 404 &&
  rawIpHost.statusCode === 404 &&
  suffixHost.statusCode === 404 &&
  wrongSniRejected &&
  missingSniRejected &&
  directBackend;

console.log(JSON.stringify({
  ok,
  control_plane_stopped: true,
  xds_unavailable: xdsUnavailable,
  sds_unavailable: sdsUnavailable,
  before_status: before.statusCode,
  after_status: after.statusCode,
  before_serial_present: Boolean(before.serialNumber),
  after_serial_present: Boolean(after.serialNumber),
  serial_retained_during_outage: serialRetained,
  backend_mtls_authorized_before: before.body.client_authorized === true,
  backend_mtls_authorized_after: after.body.client_authorized === true,
  backend_client_subject_after: after.body.client_subject ?? null,
  access_policy_authorized_before: before.body.policy_authorized === true,
  access_policy_authorized_after: after.body.policy_authorized === true,
  identity_headers_sanitized_after: after.body.client_cert_header_present === false,
  wrong_host_status: wrongHost.statusCode,
  raw_ip_host_status: rawIpHost.statusCode,
  suffix_host_status: suffixHost.statusCode,
  wrong_sni_rejected: wrongSniRejected,
  missing_sni_rejected: missingSniRejected,
  direct_backend_blocked: directBackend,
}, null, 2));

process.exitCode = ok ? 0 : 1;
