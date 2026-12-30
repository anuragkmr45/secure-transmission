import { readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
  bindDemoSessionToDevice,
  sessionMatchesVerifiedDevice,
  verifiedClientDevice,
} from "./session-binding.mjs";

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
}

const port = Number(process.env.PORT ?? 9443);
const healthPort = Number(process.env.HEALTH_PORT ?? 9081);
const policyUrl = required("POLICY_DECISION_URL");
const applicationFqdn = required("APPLICATION_FQDN");
const authLoginUrl = process.env.AUTH_LOGIN_URL ?? policyUrl.replace(/\/policy\/decide$/u, "/auth/login");
const serviceTokenDocument = readFileSync(process.env.SERVICE_TOKEN_FILE ?? "/run/secrets/gateway_service_token", "utf8").trim();
const serviceToken = serviceTokenDocument.startsWith("{") ? JSON.parse(serviceTokenDocument).token : serviceTokenDocument;
const clientCa = readFileSync(process.env.CLIENT_CA_FILE ?? "/run/secrets/tunnel_ca");
const backendCa = readFileSync(process.env.BACKEND_CA_FILE ?? "/run/secrets/tunnel_ca");
const key = readFileSync(process.env.TLS_KEY_FILE ?? "/run/secrets/gateway_tls_key");
const cert = readFileSync(process.env.TLS_CERT_FILE ?? "/run/secrets/gateway_tls_certificate");
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const demoSessions = new Map();
const demoSessionTtlMs = 30 * 60 * 1000;
const pqcCapabilityFreshnessMs = 24 * 60 * 60 * 1000;

const pqcArchitectureStyles = `
.pqc-info{position:relative;margin:0 0 1.25rem}.pqc-badge{display:inline-flex;align-items:center;gap:.45rem;position:relative;list-style:none;border:1px solid #62e6a7;border-radius:999px;padding:.42rem .78rem;background:#0b2b27;color:#9af2c8;font-size:.82rem;font-weight:800;letter-spacing:.02em;cursor:pointer}.pqc-badge::-webkit-details-marker{display:none}.pqc-badge:focus-visible{outline:3px solid #8bbcff;outline-offset:3px}.pqc-badge::after{content:attr(data-tooltip);position:absolute;z-index:4;top:calc(100% + .65rem);left:0;width:min(300px,75vw);padding:.65rem .75rem;border:1px solid #45617f;border-radius:9px;background:#07111f;color:#eaf2ff;font-size:.78rem;font-weight:500;line-height:1.4;letter-spacing:0;box-shadow:0 10px 30px #0009;opacity:0;visibility:hidden;transform:translateY(-4px);transition:opacity .15s ease,transform .15s ease}.pqc-badge:hover::after,.pqc-badge:focus-visible::after{opacity:1;visibility:visible;transform:translateY(0)}.pqc-info[open] .pqc-badge::after{display:none}.pqc-drawer{position:fixed;z-index:20;inset:0 0 0 auto;width:min(460px,calc(100vw - 2rem));box-sizing:border-box;overflow:auto;padding:2rem;background:#0b192b;border-left:1px solid #45617f;box-shadow:-20px 0 70px #000b}.pqc-drawer h2{margin:.2rem 0 1rem;color:#fff;font-size:1.35rem}.pqc-drawer h3{margin:1.3rem 0 .45rem;color:#9af2c8;font-size:1rem}.pqc-drawer p,.pqc-drawer li{color:#c6d5e6;line-height:1.55}.pqc-drawer ul{padding-left:1.2rem}.pqc-close-hint{display:block;margin-top:1.5rem;color:#8fa9c4;font-size:.82rem}.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}`;

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "\"": "&quot;",
    "'": "&#39;",
  })[character]);
}

function forcedAccessUrl(reason) {
  // Stay on this client-certificate-authenticated origin. The public access
  // portal cannot recover device context from an ordinary browser redirect;
  // the installed Windows client uses the separate mTLS portal-launch flow.
  const target = new URL("/login", "https://gateway.invalid");
  target.searchParams.set("force_login", "1");
  target.searchParams.set("prompt", "login");
  target.searchParams.set("reason", reason);
  return `${target.pathname}${target.search}`;
}

function redirectToAccess(response, reason) {
  response.writeHead(303, {
    location: forcedAccessUrl(reason),
    "set-cookie": "st_demo_tunnel_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict",
    "cache-control": "no-store",
    "referrer-policy": "no-referrer",
  });
  response.end();
}

function sessionDigest(token) {
  return createHash("sha256").update(token, "utf8").digest("base64url");
}

function renderPqcArchitectureBadge() {
  return `<details class="pqc-info"><summary class="pqc-badge" aria-describedby="pqc-tooltip" data-tooltip="Open the hybrid cryptography architecture, evidence gates, and production key-provider controls."><span aria-hidden="true">&#9670;</span> PQC-grade architecture</summary><span id="pqc-tooltip" class="sr-only" role="tooltip">Open the hybrid cryptography architecture, evidence gates, and production key-provider controls.</span><aside class="pqc-drawer" role="region" aria-labelledby="pqc-drawer-title"><h2 id="pqc-drawer-title">How PQC-grade protection is delivered</h2><p>The protected-path design combines X25519 with ML-KEM-768 through an RFC 9370 additional key exchange, then protects traffic with AES-256-GCM. Rekey and classical-only downgrade rejection are mandatory evidence gates.</p><h3>Verified labels</h3><p>Capability wording activates only from fresh, hash-bound verifier evidence covering X25519 + ML-KEM-768 negotiation, AES-256-GCM traffic, rekey, and downgrade rejection. A live connection receives the hybrid badge only when its trusted telemetry reports the exact approved algorithms and a positive downgrade-rejection result.</p><h3>Production key lifecycle</h3><ul><li>External QRNG, CA, and HSM provider contract for controlled entropy and non-exportable key custody.</li><li>ML-DSA signing provider rooted in offline trust anchors.</li><li>Audited issuance, rotation, revocation, and evidence retention.</li><li>Fail-closed proposal policy when the approved hybrid exchange is not negotiated.</li></ul><span class="pqc-close-hint">Activate the badge again to close this drawer.</span></aside></details>`;
}

function parseCookies(header) {
  const cookies = new Map();
  for (const part of String(header ?? "").split(";")) {
    const index = part.indexOf("=");
    if (index <= 0) continue;
    const name = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (name) cookies.set(name, value);
  }
  return cookies;
}

function pruneSessions(now = Date.now()) {
  for (const [token, session] of demoSessions) {
    if (session.expiresAtMs <= now) demoSessions.delete(token);
  }
}

function currentSession(request, verifiedDevice) {
  pruneSessions();
  const token = parseCookies(request.headers.cookie).get("st_demo_tunnel_session");
  const digest = token ? sessionDigest(token) : null;
  const session = digest ? demoSessions.get(digest) : null;
  if (!session) return null;
  if (!sessionMatchesVerifiedDevice(session, verifiedDevice)) {
    console.warn(JSON.stringify({
      level: "warn",
      event: "tunnel.session_device_binding_rejected",
      device_id: verifiedDevice.deviceId,
    }));
    return null;
  }
  return { digest, session };
}

function currentIdentity(request, verifiedDevice) {
  const current = currentSession(request, verifiedDevice);
  if (!current) return null;
  return {
    id: current.session.identityId,
    username: current.session.username,
    mfa: true,
    source: "demo-login",
  };
}

function renderLogin(errorMessage = "") {
  const error = errorMessage ? `<p class="error">${escapeHtml(errorMessage)}</p>` : "";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Secure Transmission access</title><style>body{margin:0;background:#08111f;color:#eaf2ff;font:16px system-ui,sans-serif}main{max-width:520px;margin:8vh auto;padding:2rem}.card{background:#101f34;border:1px solid #294463;border-radius:18px;padding:2rem;box-shadow:0 20px 70px #0008}label{display:block;margin:1rem 0 .35rem;color:#b9c9dc}input{width:100%;box-sizing:border-box;border:1px solid #45617f;border-radius:10px;background:#07111f;color:#fff;padding:.75rem;font:inherit}button{margin-top:1.2rem;border:0;border-radius:999px;background:#62e6a7;color:#052417;padding:.8rem 1.1rem;font-weight:800;cursor:pointer}.error{background:#3b1420;color:#ffd5df;border:1px solid #7d3144;border-radius:10px;padding:.8rem}p{color:#b9c9dc}${pqcArchitectureStyles}</style></head><body><main>${renderPqcArchitectureBadge()}<section class="card"><h1>Sign in through the secure tunnel</h1><p>The enrolled device certificate was accepted. Enter your own credentials and current authenticator code to open only your assigned applications.</p>${error}<form method="post" action="/login"><label for="username">Username</label><input id="username" name="username" autocomplete="username" required autofocus><label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required><label for="mfa_code">MFA code</label><input id="mfa_code" name="mfa_code" inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" required><button type="submit">Sign in and open assigned app</button></form></section></main></body></html>`;
}

function sendHtml(response, status, html, extraHeaders = {}) {
  response.writeHead(status, {
    "content-type": "text/html; charset=utf-8",
    "content-length": Buffer.byteLength(html),
    "cache-control": "no-store",
    "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    ...extraHeaders,
  });
  response.end(html);
}

function send(response, status, message, extraHeaders = {}) {
  const body = `${message}\n`;
  response.writeHead(status, {
    "content-type": "text/plain; charset=utf-8",
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    ...extraHeaders,
  });
  response.end(body);
}

async function login(username, password, mfaCode) {
  const response = await fetch(authLoginUrl, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({ username, password, mfa_code: mfaCode }),
    signal: AbortSignal.timeout(4_000),
  });
  if (!response.ok) return null;
  const body = await response.json();
  if (body?.mfa !== true || !uuidPattern.test(String(body?.identity?.id ?? ""))) return null;
  return {
    identityId: String(body.identity.id),
    username: String(body.identity.username ?? username),
  };
}

async function readForm(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 4096) throw new Error("login form is too large");
    chunks.push(chunk);
  }
  return new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
}

async function decide(deviceId, certificateSerial, tunnelId, identity) {
  const response = await fetch(policyUrl, {
    method: "POST",
    headers: { authorization: `Bearer ${serviceToken}`, "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({
      identity_id: identity.id,
      device_id: deviceId,
      application_fqdn: applicationFqdn,
      source_zone: "demo-tunnel",
      posture_state: "compliant",
      certificate_serial: certificateSerial,
      mfa: identity.mfa === true,
      tunnel_id: tunnelId,
    }),
    signal: AbortSignal.timeout(4_000),
  });
  if (!response.ok) throw new Error(`policy service returned ${response.status}`);
  return response.json();
}

function safeTelemetryToken(value, maxLength = 256) {
  if (typeof value !== "string") return null;
  const token = value.trim();
  return token.length > 0
    && token.length <= maxLength
    && /^[A-Za-z0-9+_.:,/ -]+$/u.test(token)
    ? token
    : null;
}

function isFreshVerifiedPqcCapability(summary, now = Date.now()) {
  if (!summary || typeof summary !== "object") return false;
  const verifiedAt = Date.parse(String(summary.evidence?.verified_at ?? ""));
  const validUntil = Date.parse(String(summary.evidence?.valid_until ?? ""));
  return summary.verified === true
    && summary.state === "hybrid-pqc-capability-verified"
    && /^[a-f0-9]{64}$/u.test(String(summary.evidence?.artifact_sha256 ?? ""))
    && summary.evidence?.base_key_exchange === "X25519"
    && summary.evidence?.additional_key_exchange === "ML-KEM-768"
    && summary.evidence?.traffic_cipher === "AES-256-GCM"
    && summary.evidence?.rekey_verified === true
    && summary.evidence?.downgrade_rejection_verified === true
    && Number.isFinite(verifiedAt)
    && Number.isFinite(validUntil)
    && verifiedAt <= now + 5 * 60 * 1000
    && now - verifiedAt <= pqcCapabilityFreshnessMs
    && validUntil > now;
}

function verifiedConnectionTelemetry(decision) {
  const telemetry = decision?.connection_telemetry;
  const pqc = telemetry?.pqc;
  const additionalKeyExchange = safeTelemetryToken(pqc?.additional_key_exchange, 64);
  const trafficCipher = safeTelemetryToken(telemetry?.traffic_cipher, 64);
  const negotiatedProposal = safeTelemetryToken(telemetry?.negotiated_proposal);
  const hybridVerified = telemetry?.evidence_verified === true
    && telemetry?.source === "live-verified"
    && telemetry?.classical_key_exchange === "X25519"
    && additionalKeyExchange === "ML-KEM-768"
    && trafficCipher === "AES-256-GCM"
    && negotiatedProposal !== null
    && telemetry?.approved_proposal_matches === true
    && pqc?.downgrade_rejected === true;
  return {
    hybridVerified,
    capabilityVerified: isFreshVerifiedPqcCapability(decision?.pqc_capability_summary),
    classicalKeyExchange: safeTelemetryToken(telemetry?.classical_key_exchange, 64),
    additionalKeyExchange,
    trafficCipher,
    negotiatedProposal,
    approvedProposalMatches: telemetry?.approved_proposal_matches === true,
    downgradeRejected: pqc?.downgrade_rejected === true,
  };
}

function proxyAllowedRequest(request, response, decision, context) {
  const backend = decision.backend_pool?.find((candidate) => candidate.protocol === "https");
  if (!backend) {
    send(response, 502, "Access policy allowed the request, but no validated HTTPS backend is configured.");
    return;
  }
  const upstream = https.request({
    hostname: backend.host,
    port: backend.port,
    path: request.url,
    method: request.method,
    servername: backend.host,
    ca: backendCa,
    rejectUnauthorized: true,
    minVersion: "TLSv1.3",
    maxVersion: "TLSv1.3",
    timeout: 5_000,
    headers: {
      host: applicationFqdn,
      connection: "close",
      "user-agent": String(request.headers["user-agent"] ?? "secure-transmission-demo-client").slice(0, 300),
      "x-demo-device-id": context.deviceId,
      "x-demo-identity-id": context.identity.id,
      "x-demo-identity-username": context.identity.username,
      "x-demo-identity-source": context.identity.source,
      "x-demo-tunnel-id": context.tunnelId,
      "x-demo-client-tls": context.protocol,
      "x-demo-client-cipher": context.cipher,
      "x-demo-pqc-connection-state": context.pqc.hybridVerified ? "hybrid-pqc-verified" : "pqc-grade-architecture",
      ...(context.pqc.capabilityVerified ? { "x-demo-pqc-capability-state": "hybrid-pqc-capability-verified" } : {}),
      ...(context.pqc.classicalKeyExchange ? { "x-demo-pqc-classical-key-exchange": context.pqc.classicalKeyExchange } : {}),
      ...(context.pqc.additionalKeyExchange ? { "x-demo-pqc-additional-key-exchange": context.pqc.additionalKeyExchange } : {}),
      ...(context.pqc.trafficCipher ? { "x-demo-pqc-traffic-cipher": context.pqc.trafficCipher } : {}),
      ...(context.pqc.negotiatedProposal ? { "x-demo-pqc-negotiated-proposal": context.pqc.negotiatedProposal } : {}),
      ...(context.pqc.approvedProposalMatches ? { "x-demo-pqc-approved-proposal-matches": "true" } : {}),
      ...(context.pqc.downgradeRejected ? { "x-demo-pqc-downgrade-rejected": "true" } : {}),
    },
  }, (upstreamResponse) => {
    const backendSocket = upstreamResponse.socket;
    const backendCipher = backendSocket.getCipher();
    const headers = { ...upstreamResponse.headers };
    delete headers["set-cookie"];
    headers["cache-control"] = "no-store";
    headers["x-secure-tunnel-id"] = context.tunnelId;
    headers["x-secure-tunnel-identity"] = context.identity.id;
    headers["x-secure-tunnel-identity-source"] = context.identity.source;
    headers["x-secure-tunnel-policy"] = decision.policy_id ?? "unknown";
    headers["x-secure-gateway-policy-epoch"] = String(decision.gateway_policy_epoch ?? "unknown");
    headers["x-secure-tunnel-decision"] = "allow";
    headers["x-secure-tunnel-protocol"] = context.protocol;
    headers["x-secure-backend-protocol"] = backendSocket.getProtocol() ?? "unknown";
    headers["x-secure-backend-cipher"] = backendCipher?.standardName ?? backendCipher?.name ?? "unknown";
    headers["x-secure-pqc-connection-state"] = context.pqc.hybridVerified ? "hybrid-pqc-verified" : "pqc-grade-architecture";
    if (context.pqc.capabilityVerified) headers["x-secure-pqc-capability-state"] = "hybrid-pqc-capability-verified";
    if (context.pqc.classicalKeyExchange) headers["x-secure-pqc-classical-key-exchange"] = context.pqc.classicalKeyExchange;
    if (context.pqc.additionalKeyExchange) headers["x-secure-pqc-additional-key-exchange"] = context.pqc.additionalKeyExchange;
    if (context.pqc.trafficCipher) headers["x-secure-pqc-traffic-cipher"] = context.pqc.trafficCipher;
    if (context.pqc.negotiatedProposal) headers["x-secure-pqc-negotiated-proposal"] = context.pqc.negotiatedProposal;
    if (context.pqc.approvedProposalMatches) headers["x-secure-pqc-approved-proposal-matches"] = "true";
    if (context.pqc.downgradeRejected) headers["x-secure-pqc-downgrade-rejected"] = "true";
    response.writeHead(upstreamResponse.statusCode ?? 502, headers);
    upstreamResponse.pipe(response);
  });
  upstream.on("timeout", () => upstream.destroy(new Error("backend timeout")));
  upstream.on("error", () => {
    if (!response.headersSent) send(response, 502, "The protected application backend is unavailable.");
    else response.destroy();
  });
  request.pipe(upstream);
}

const server = https.createServer({
  key,
  cert,
  ca: clientCa,
  requestCert: true,
  rejectUnauthorized: true,
  minVersion: "TLSv1.3",
  maxVersion: "TLSv1.3",
}, async (request, response) => {
  const verifiedDevice = verifiedClientDevice(request.socket);
  if (!verifiedDevice) {
    send(response, 403, "A valid enrolled device certificate is required.");
    return;
  }
  const { deviceId, certificateSerial } = verifiedDevice;

  const requestUrl = new URL(request.url ?? "/", "https://gateway.invalid");
  if (request.method === "GET" && (requestUrl.pathname === "/login" || requestUrl.pathname === "/access/" || requestUrl.pathname === "/access")) {
    sendHtml(response, 200, renderLogin());
    return;
  }
  if (request.method === "POST" && requestUrl.pathname === "/login") {
    try {
      const form = await readForm(request);
      const username = String(form.get("username") ?? "");
      const password = String(form.get("password") ?? "");
      const mfaCode = String(form.get("mfa_code") ?? "");
      if (!username || !password || !/^\d{6}$/u.test(mfaCode)) {
        sendHtml(response, 400, renderLogin("Username, password, and six-digit MFA code are required."));
        return;
      }
      const authenticated = await login(username, password, mfaCode);
      if (!authenticated) {
        sendHtml(response, 401, renderLogin("Login failed or MFA was not satisfied."));
        return;
      }
      const token = randomBytes(32).toString("base64url");
      demoSessions.set(
        sessionDigest(token),
        bindDemoSessionToDevice(authenticated, verifiedDevice, Date.now() + demoSessionTtlMs),
      );
      response.writeHead(303, {
        location: "/",
        "set-cookie": `st_demo_tunnel_session=${token}; Path=/; Max-Age=${Math.floor(demoSessionTtlMs / 1000)}; HttpOnly; Secure; SameSite=Strict`,
        "cache-control": "no-store",
      });
      response.end();
    } catch (error) {
      console.warn(JSON.stringify({ level: "warn", event: "tunnel.login_failed", message: error.message }));
      sendHtml(response, 400, renderLogin("Login request could not be processed."));
    }
    return;
  }
  if (request.method === "POST" && requestUrl.pathname === "/logout") {
    const current = currentSession(request, verifiedDevice);
    if (current) demoSessions.delete(current.digest);
    redirectToAccess(response, "signed_out");
    return;
  }

  const identity = currentIdentity(request, verifiedDevice);
  if (!identity) {
    redirectToAccess(response, "authentication_required");
    return;
  }
  if (request.method !== "GET" && request.method !== "HEAD") {
    send(response, 405, "Only GET, HEAD, and demo login POST are enabled.", { allow: "GET, HEAD, POST" });
    return;
  }

  const tunnelId = randomUUID();
  const cipher = request.socket.getCipher();
  const context = {
    deviceId,
    identity,
    tunnelId,
    protocol: request.socket.getProtocol() ?? "unknown",
    cipher: cipher?.standardName ?? cipher?.name ?? "unknown",
  };
  try {
    const decision = await decide(deviceId, certificateSerial, tunnelId, identity);
    if (decision.decision !== "allow") {
      send(response, 403, `Access denied by device policy: ${decision.reason}.`, {
        "x-secure-tunnel-id": tunnelId,
        "x-secure-tunnel-identity": identity.id,
        "x-secure-tunnel-identity-source": identity.source,
        "x-secure-tunnel-decision": "deny",
        "x-secure-gateway-policy-epoch": String(decision.gateway_policy_epoch ?? "unknown"),
      });
      return;
    }
    context.pqc = verifiedConnectionTelemetry(decision);
    proxyAllowedRequest(request, response, decision, context);
  } catch (error) {
    console.error(JSON.stringify({ level: "error", event: "tunnel.policy_error", tunnel_id: tunnelId, message: error.message }));
    send(response, 503, "The policy service is unavailable; access failed closed.", { "x-secure-tunnel-id": tunnelId });
  }
});

server.on("tlsClientError", (error) => {
  console.warn(JSON.stringify({ level: "warn", event: "tunnel.tls_client_rejected", code: error.code ?? "TLS_ERROR" }));
});

const health = http.createServer((_request, response) => {
  response.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
  response.end('{"status":"ready"}\n');
});

server.listen(port, "0.0.0.0");
health.listen(healthPort, "127.0.0.1");

function shutdown() {
  health.close();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 5_000).unref();
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
