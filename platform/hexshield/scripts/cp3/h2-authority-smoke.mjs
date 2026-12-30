#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import http2 from "node:http2";

const gatewayPort = Number(process.env.HEXSHIELD_GATEWAY_PORT ?? 19443);
const caPath = process.env.HEXSHIELD_CP3_ROOT_CA;
const domain = "app.hexshield.test";

if (!caPath) {
  console.error("HEXSHIELD_CP3_ROOT_CA is required");
  process.exit(1);
}

const ca = await readFile(caPath, "utf8");

async function http2Gateway({ servername = domain, authority = domain, path = "/" } = {}) {
  const client = http2.connect(`https://127.0.0.1:${gatewayPort}`, {
    ca,
    servername,
    rejectUnauthorized: true,
    ALPNProtocols: ["h2"],
  });

  try {
    await waitForConnect(client);
    const response = await requestJson(client, {
      ":method": "GET",
      ":scheme": "https",
      ":path": path,
      ":authority": authority,
    });
    return {
      ...response,
      negotiated_protocol: client.socket?.alpnProtocol ?? null,
    };
  } finally {
    client.close();
  }
}

function waitForConnect(client) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      client.destroy(new Error("HTTP/2 gateway connection timed out"));
    }, 5000);
    client.once("connect", () => {
      clearTimeout(timer);
      resolve();
    });
    client.once("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

function requestJson(client, headers) {
  return new Promise((resolve, reject) => {
    const request = client.request(headers);
    const chunks = [];
    let statusCode = null;
    const timer = setTimeout(() => {
      request.close(http2.constants.NGHTTP2_CANCEL);
      reject(new Error("HTTP/2 gateway request timed out"));
    }, 5000);

    request.once("response", (responseHeaders) => {
      statusCode = responseHeaders[":status"] ?? null;
    });
    request.on("data", (chunk) => chunks.push(chunk));
    request.once("end", () => {
      clearTimeout(timer);
      const text = Buffer.concat(chunks).toString("utf8");
      let body = text;
      try {
        body = JSON.parse(text);
      } catch {
        // Keep Envoy error bodies as text for negative-path assertions.
      }
      resolve({ statusCode, body });
    });
    request.once("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    request.end();
  });
}

const accepted = await http2Gateway({ path: "/h2-authority" });
const wrongAuthority = await http2Gateway({ authority: "backend.hexshield.test", path: "/h2-wrong-authority" });
const rawIpAuthority = await http2Gateway({ authority: "127.0.0.1", path: "/h2-raw-ip-authority" });
const suffixAuthority = await http2Gateway({ authority: "app.hexshield.test.evil", path: "/h2-suffix-authority" });

const ok = accepted.statusCode === 200 &&
  accepted.negotiated_protocol === "h2" &&
  accepted.body.service === "hexshield-test-backend" &&
  accepted.body.host === domain &&
  accepted.body.client_authorized === true &&
  accepted.body.client_subject === "gateway-a.hexshield.test" &&
  accepted.body.client_cert_header_present === false &&
  accepted.body.policy_authorized === true &&
  wrongAuthority.statusCode === 404 &&
  rawIpAuthority.statusCode === 404 &&
  suffixAuthority.statusCode === 404;

console.log(JSON.stringify({
  ok,
  accepted_status: accepted.statusCode,
  negotiated_protocol: accepted.negotiated_protocol,
  accepted_authority: accepted.body.host,
  backend_service: accepted.body.service,
  backend_mtls_authorized: accepted.body.client_authorized === true,
  backend_client_subject: accepted.body.client_subject,
  access_policy_authorized: accepted.body.policy_authorized === true,
  identity_headers_sanitized: accepted.body.client_cert_header_present === false,
  wrong_authority_status: wrongAuthority.statusCode,
  raw_ip_authority_status: rawIpAuthority.statusCode,
  suffix_authority_status: suffixAuthority.statusCode,
}, null, 2));

process.exitCode = ok ? 0 : 1;
