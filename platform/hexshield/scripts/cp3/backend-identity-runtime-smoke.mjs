#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import { loadControlTls } from "./control-client.mjs";

const gatewayPort = Number(process.env.HEXSHIELD_GATEWAY_PORT ?? 19443);
const xdsPort = Number(process.env.HEXSHIELD_XDS_PORT ?? 18083);
const caPath = process.env.HEXSHIELD_CP3_ROOT_CA;
const domain = "app.hexshield.test";
const expectedBackendIdentity = "backend.hexshield.test";
const wrongBackendIdentity = "wrong-backend.hexshield.test";

if (!caPath) {
  console.error("HEXSHIELD_CP3_ROOT_CA is required");
  process.exit(1);
}

const ca = await readFile(caPath, "utf8");
const controlTls = await loadControlTls();

const before = await httpsGateway("/backend-identity-before");
const wrongRotation = await postXds("/backend-identity", {
  backend_identity_policy: "DNS_SAN",
  backend_identity: wrongBackendIdentity,
});
const wrongVersion = wrongRotation.body.version;
const wrongState = await waitForClusterVersion(wrongVersion);
const rejected = await waitForBackendRejection("/backend-identity-wrong-san");
const recoveryRotation = await postXds("/backend-identity", {
  backend_identity_policy: "DNS_SAN",
  backend_identity: expectedBackendIdentity,
});
const recoveryVersion = recoveryRotation.body.version;
const recoveredState = await waitForClusterVersion(recoveryVersion);
const after = await httpsGateway("/backend-identity-after");

const ok = before.statusCode === 200 &&
  wrongRotation.statusCode === 202 &&
  wrongState.served === true &&
  rejected.rejected === true &&
  rejected.statusCode === 503 &&
  recoveryRotation.statusCode === 202 &&
  recoveredState.served === true &&
  after.statusCode === 200 &&
  after.body.client_authorized === true &&
  after.body.client_subject === "gateway-a.hexshield.test" &&
  after.body.policy_authorized === true;

console.log(JSON.stringify({
  ok,
  before_status: before.statusCode,
  wrong_rotation_status: wrongRotation.statusCode,
  wrong_rotation_version: wrongVersion,
  wrong_rotation_served: wrongState.served,
  wrong_rotation_ack: wrongState.ack,
  rejected_status: rejected.statusCode,
  rejected_attempts: rejected.attempts,
  rejected_without_backend_success: rejected.rejected,
  recovery_rotation_status: recoveryRotation.statusCode,
  recovery_rotation_version: recoveryVersion,
  recovery_rotation_served: recoveredState.served,
  recovery_rotation_ack: recoveredState.ack,
  after_status: after.statusCode,
  backend_mtls_authorized_after: after.body.client_authorized === true,
  backend_client_subject_after: after.body.client_subject ?? null,
  access_policy_authorized_after: after.body.policy_authorized === true,
}, null, 2));

process.exitCode = ok ? 0 : 1;

function httpsGateway(path) {
  return new Promise((resolve, reject) => {
    const request = https.request({
      method: "GET",
      hostname: "127.0.0.1",
      port: gatewayPort,
      path,
      servername: domain,
      ca,
      headers: {
        host: domain,
        connection: "close",
      },
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8");
      let body = {};
      try {
        body = JSON.parse(text);
      } catch {
        body = { text };
      }
      resolve({ statusCode: response.statusCode, body });
    });
    request.on("error", reject);
    request.end();
  });
}

async function waitForBackendRejection(path) {
  const attempts = [];
  const deadline = Date.now() + 8000;
  while (Date.now() < deadline) {
    const result = await httpsGateway(path);
    attempts.push(result.statusCode);
    if (result.statusCode !== 200) {
      return { rejected: true, statusCode: result.statusCode, attempts };
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  return { rejected: false, statusCode: attempts.at(-1) ?? null, attempts };
}

function postXds(path, body) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(JSON.stringify(body));
    const request = https.request({
      method: "POST",
      hostname: "127.0.0.1",
      port: xdsPort,
      path,
      servername: "xds.hexshield.test",
      ca,
      cert: controlTls.cert,
      key: controlTls.key,
      headers: {
        "content-type": "application/json",
        "content-length": payload.length,
      },
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8");
      resolve({ statusCode: response.statusCode, body: text ? JSON.parse(text) : {} });
    });
    request.on("error", reject);
    request.write(payload);
    request.end();
  });
}

function getXdsState() {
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
      reject(new Error("sds state timeout"));
    });
    request.on("error", reject);
    request.end();
  });
}

async function waitForClusterVersion(version) {
  const deadline = Date.now() + 8000;
  let last = null;
  while (Date.now() < deadline) {
    last = await getXdsState();
    const cluster = last.resources?.clusters ?? {};
    if (cluster.last_served_version === version) {
      return { served: true, ack: cluster.last_ack_version ?? null, state: cluster };
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  return {
    served: false,
    ack: last?.resources?.clusters?.last_ack_version ?? null,
    state: last?.resources?.clusters ?? null,
  };
}
