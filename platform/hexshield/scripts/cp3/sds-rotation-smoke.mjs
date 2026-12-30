#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import https from "node:https";
import { controlJson, loadControlTls } from "./control-client.mjs";

const gatewayPort = Number(process.env.HEXSHIELD_GATEWAY_PORT ?? 19443);
const sdsPort = Number(process.env.HEXSHIELD_SDS_STATE_PORT ?? 18085);
const caPath = process.env.HEXSHIELD_CP3_ROOT_CA;
const domain = "app.hexshield.test";
const secretName = "app.hexshield.test/gateway-server";

if (!caPath) {
  console.error("HEXSHIELD_CP3_ROOT_CA is required");
  process.exit(1);
}

const ca = await readFile(caPath, "utf8");
const controlTls = await loadControlTls();

function httpJson({ method = "GET", path }) {
  return controlJson({
    method,
    path,
    port: sdsPort,
    servername: "sds.hexshield.test",
    tls: controlTls,
    timeout: 2000,
  });
}

function httpsGateway() {
  return new Promise((resolve, reject) => {
    const request = https.request({
      method: "GET",
      hostname: "127.0.0.1",
      port: gatewayPort,
      path: "/rotation-check",
      servername: domain,
      ca,
      agent: false,
      headers: {
        host: domain,
      },
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      const certificate = response.socket.getPeerCertificate();
      resolve({
        statusCode: response.statusCode,
        serialNumber: certificate?.serialNumber ?? null,
        body: JSON.parse(Buffer.concat(chunks).toString("utf8")),
      });
    });
    request.on("error", reject);
    request.end();
  });
}

async function waitForSecret(predicate) {
  const deadline = Date.now() + 15000;
  let last = null;
  while (Date.now() < deadline) {
    last = await httpJson({ path: "/state" });
    const secret = last.body.secrets?.[secretName];
    if (last.statusCode === 200 && predicate(secret, last.body)) {
      return last;
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  return last;
}

const initialState = await waitForSecret((secret) => secret?.last_ack_version === "gateway-a-sds-v1");
const initialGateway = await httpsGateway();
const rotate = await httpJson({ method: "POST", path: "/rotate" });
const rotatedState = await waitForSecret((secret) => (
  secret?.last_ack_version === "gateway-a-sds-v2" &&
  secret?.last_known_good_version === "gateway-a-sds-v2" &&
  secret?.successful_rotations >= 1
));
const rotatedGateway = await httpsGateway();
const invalid = await httpJson({ method: "POST", path: "/inject-invalid" });
const invalidState = await waitForSecret((secret) => (
  secret?.last_nack_rejected_version === "gateway-a-sds-bad-v1" &&
  secret?.last_ack_version === "gateway-a-sds-v2" &&
  secret?.last_known_good_version === "gateway-a-sds-v2"
));
const afterInvalidGateway = await httpsGateway();

const initialSecret = initialState?.body?.secrets?.[secretName] ?? {};
const rotatedSecret = rotatedState?.body?.secrets?.[secretName] ?? {};
const invalidSecret = invalidState?.body?.secrets?.[secretName] ?? {};

const ok = initialGateway.statusCode === 200 &&
  rotatedGateway.statusCode === 200 &&
  afterInvalidGateway.statusCode === 200 &&
  initialGateway.serialNumber &&
  rotatedGateway.serialNumber &&
  initialGateway.serialNumber !== rotatedGateway.serialNumber &&
  rotatedGateway.serialNumber === afterInvalidGateway.serialNumber &&
  rotate.statusCode === 202 &&
  rotate.body.version === "gateway-a-sds-v2" &&
  invalid.statusCode === 202 &&
  invalid.body.version === "gateway-a-sds-bad-v1" &&
  initialSecret.last_ack_version === "gateway-a-sds-v1" &&
  rotatedSecret.last_ack_version === "gateway-a-sds-v2" &&
  invalidSecret.last_nack_rejected_version === "gateway-a-sds-bad-v1" &&
  invalidSecret.last_ack_version === "gateway-a-sds-v2" &&
  invalidSecret.last_known_good_version === "gateway-a-sds-v2";

console.log(JSON.stringify({
  ok,
  initial_gateway_status: initialGateway.statusCode,
  rotated_gateway_status: rotatedGateway.statusCode,
  after_invalid_gateway_status: afterInvalidGateway.statusCode,
  initial_serial_present: Boolean(initialGateway.serialNumber),
  rotated_serial_present: Boolean(rotatedGateway.serialNumber),
  serial_changed_on_rotation: initialGateway.serialNumber !== rotatedGateway.serialNumber,
  serial_retained_after_invalid_sds: rotatedGateway.serialNumber === afterInvalidGateway.serialNumber,
  initial_ack_version: initialSecret.last_ack_version ?? null,
  rotate_status: rotate.statusCode,
  rotate_version: rotate.body.version ?? null,
  rotated_ack_version: rotatedSecret.last_ack_version ?? null,
  invalid_status: invalid.statusCode,
  invalid_version: invalid.body.version ?? null,
  last_nack_version_info: invalidSecret.last_nack_version ?? null,
  last_nack_response_nonce: invalidSecret.last_nack_response_nonce ?? null,
  last_nack_rejected_version: invalidSecret.last_nack_rejected_version ?? null,
  retained_ack_version: invalidSecret.last_ack_version ?? null,
  retained_lkg_version: invalidSecret.last_known_good_version ?? null,
}, null, 2));

process.exitCode = ok ? 0 : 1;
