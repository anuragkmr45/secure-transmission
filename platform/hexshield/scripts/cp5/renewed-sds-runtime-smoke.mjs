#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import https from "node:https";
import { controlJson, loadControlTls } from "../cp3/control-client.mjs";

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

function httpJson({ method = "GET", path, body = null }) {
  return controlJson({
    method,
    path,
    body,
    port: sdsPort,
    servername: "sds.hexshield.test",
    tls: controlTls,
    timeout: 3000,
  });
}

function httpsGateway() {
  return new Promise((resolve, reject) => {
    const request = https.request({
      method: "GET",
      hostname: "127.0.0.1",
      port: gatewayPort,
      path: "/cp5-renewed-sds-check",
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

const initialState = await waitForSecret((secret) => Boolean(secret?.last_ack_version));
const initialGateway = await httpsGateway();
const renewed = await httpJson({ method: "POST", path: "/rotate-renewed-certificate" });
const renewedVersion = renewed.body.version ?? null;
const renewedSerial = renewed.body.serial_number ?? null;
const renewedCertificateId = renewed.body.certificate_id ?? null;
const renewedState = await waitForSecret((secret) => (
  renewedVersion &&
  secret?.last_ack_version === renewedVersion &&
  secret?.last_known_good_version === renewedVersion &&
  secret?.last_certificate_id === renewedCertificateId &&
  secret?.last_serial_number === renewedSerial
));
const renewedGateway = await httpsGateway();
const invalid = await httpJson({ method: "POST", path: "/inject-invalid" });
const invalidState = await waitForSecret((secret) => (
  secret?.last_nack_rejected_version === "gateway-a-sds-bad-v1" &&
  secret?.last_ack_version === renewedVersion &&
  secret?.last_known_good_version === renewedVersion
));
const afterInvalidGateway = await httpsGateway();

const initialSecret = initialState?.body?.secrets?.[secretName] ?? {};
const renewedSecret = renewedState?.body?.secrets?.[secretName] ?? {};
const invalidSecret = invalidState?.body?.secrets?.[secretName] ?? {};
const renewedBodyJson = JSON.stringify(renewed.body);

const ok = initialGateway.statusCode === 200 &&
  renewedGateway.statusCode === 200 &&
  afterInvalidGateway.statusCode === 200 &&
  renewed.statusCode === 202 &&
  renewed.body.action === "rotate-renewed-certificate" &&
  renewedVersion &&
  renewedSerial &&
  initialGateway.serialNumber &&
  renewedGateway.serialNumber === renewedSerial &&
  initialGateway.serialNumber !== renewedGateway.serialNumber &&
  afterInvalidGateway.serialNumber === renewedSerial &&
  invalid.statusCode === 202 &&
  invalid.body.version === "gateway-a-sds-bad-v1" &&
  renewedSecret.last_ack_version === renewedVersion &&
  renewedSecret.last_known_good_version === renewedVersion &&
  renewedSecret.last_certificate_id === renewedCertificateId &&
  renewedSecret.last_serial_number === renewedSerial &&
  invalidSecret.last_nack_rejected_version === "gateway-a-sds-bad-v1" &&
  invalidSecret.last_ack_version === renewedVersion &&
  invalidSecret.last_known_good_version === renewedVersion &&
  !/gateway-server.*\.key|PRIVATE KEY|Authorization|Bearer|client_secret/i.test(renewedBodyJson);

console.log(JSON.stringify({
  ok,
  classification: ok ? "IMPLEMENTED_AND_RUNTIME_VERIFIED" : "IMPLEMENTED_NOT_RUNTIME_VERIFIED",
  qa_status: "QA_PENDING",
  qa_full_claimed: false,
  contains_runtime_envoy_evidence: true,
  contains_live_hexdns_evidence: false,
  contains_human_qa_signoff: false,
  initial_gateway_status: initialGateway.statusCode,
  renewed_gateway_status: renewedGateway.statusCode,
  after_invalid_gateway_status: afterInvalidGateway.statusCode,
  initial_serial_present: Boolean(initialGateway.serialNumber),
  renewed_serial_present: Boolean(renewedSerial),
  live_served_serial_matches_renewed_certificate: renewedGateway.serialNumber === renewedSerial,
  served_serial_changed_after_renewal: initialGateway.serialNumber !== renewedGateway.serialNumber,
  serial_retained_after_invalid_renewed_sds: afterInvalidGateway.serialNumber === renewedSerial,
  initial_ack_version: initialSecret.last_ack_version ?? null,
  renewed_rotation_status: renewed.statusCode,
  renewed_rotation_action: renewed.body.action ?? null,
  renewed_rotation_error: renewed.body.error ?? null,
  renewed_certificate_id: renewedCertificateId,
  renewed_sds_version: renewedVersion,
  renewed_ack_version: renewedSecret.last_ack_version ?? null,
  renewed_lkg_version: renewedSecret.last_known_good_version ?? null,
  invalid_status: invalid.statusCode,
  invalid_version: invalid.body.version ?? null,
  last_nack_rejected_version: invalidSecret.last_nack_rejected_version ?? null,
  retained_ack_version: invalidSecret.last_ack_version ?? null,
  retained_lkg_version: invalidSecret.last_known_good_version ?? null,
  key_reference_returned: /gateway-server.*\.key/i.test(renewedBodyJson),
  raw_private_key_returned: /PRIVATE KEY/.test(renewedBodyJson),
  limitations: [
    "This is local Docker runtime evidence using the HexDNS DNS-01 fixture and local step-ca.",
    "It is not live HexDNS evidence, production custody approval, independent QA signoff, UAT signoff, QA_FULL, or production readiness.",
  ],
}, null, 2));

process.exitCode = ok ? 0 : 1;
