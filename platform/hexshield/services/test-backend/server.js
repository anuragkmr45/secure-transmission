#!/usr/bin/env node
import http from "node:http";
import https from "node:https";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const port = Number(process.env.PORT ?? 8082);
const tlsEnabled = process.env.HEXSHIELD_BACKEND_TLS_ENABLED === "true";
export const GATEWAY_POLICY_AUTHORIZED_HEADER = "x-hexshield-policy-authorized";
export const DEFAULT_GATEWAY_CLIENT_IDENTITY = "gateway-a.hexshield.test";

export function createServer({
  tlsOptions = null,
  expectedGatewayIdentity = process.env.HEXSHIELD_BACKEND_EXPECTED_GATEWAY_IDENTITY ?? DEFAULT_GATEWAY_CLIENT_IDENTITY,
} = {}) {
  const serverHandler = (request, response) => handler(request, response, { expectedGatewayIdentity });
  return tlsOptions ? https.createServer(tlsOptions, serverHandler) : http.createServer(serverHandler);
}

export function handler(request, response, { expectedGatewayIdentity = DEFAULT_GATEWAY_CLIENT_IDENTITY } = {}) {
  if (request.url === "/healthz") {
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ ok: true }) + "\n");
    return;
  }

  response.writeHead(200, { "content-type": "application/json" });
  response.end(JSON.stringify({
    ok: true,
    service: "hexshield-test-backend",
    path: request.url,
    host: request.headers.host,
    forwarded_proto: request.headers["x-forwarded-proto"] ?? null,
    client_authorized: Boolean(request.socket.authorized),
    client_subject: request.socket.getPeerCertificate?.()?.subject?.CN ?? null,
    client_cert_header_present: Boolean(request.headers["x-forwarded-client-cert"]),
    policy_authorized: isGatewayPolicyAuthorized(request, { expectedGatewayIdentity }),
  }) + "\n");
}

export function isGatewayPolicyAuthorized(request, { expectedGatewayIdentity = DEFAULT_GATEWAY_CLIENT_IDENTITY } = {}) {
  return request.headers[GATEWAY_POLICY_AUTHORIZED_HEADER] === "true" &&
    request.socket.authorized === true &&
    peerIdentity(request) === expectedGatewayIdentity;
}

function peerIdentity(request) {
  const certificate = request.socket.getPeerCertificate?.();
  if (!certificate || Object.keys(certificate).length === 0) {
    return null;
  }
  return extractDnsSan(certificate) ?? certificate.subject?.CN ?? null;
}

function extractDnsSan(certificate) {
  return String(certificate.subjectaltname ?? "")
    .split(",")
    .map((value) => value.trim())
    .find((value) => value.startsWith("DNS:"))
    ?.slice("DNS:".length) ?? null;
}

function loadTlsOptions() {
  return {
    key: readFileSync(process.env.HEXSHIELD_BACKEND_TLS_KEY),
    cert: readFileSync(process.env.HEXSHIELD_BACKEND_TLS_CERT),
    ca: readFileSync(process.env.HEXSHIELD_BACKEND_TLS_CA),
    requestCert: true,
    rejectUnauthorized: true,
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const server = createServer({ tlsOptions: tlsEnabled ? loadTlsOptions() : null });
  server.listen(port, () => {
    console.log(`hexshield-test-backend listening on ${port}`);
  });
}
