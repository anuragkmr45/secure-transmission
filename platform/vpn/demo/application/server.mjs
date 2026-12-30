import { readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";

const port = Number(process.env.PORT ?? 8444);
const healthPort = Number(process.env.HEALTH_PORT ?? 8081);
const key = readFileSync(process.env.TLS_KEY_FILE ?? "/run/secrets/app_tls_key");
const cert = readFileSync(process.env.TLS_CERT_FILE ?? "/run/secrets/app_tls_certificate");

function escapeHtml(value) {
  return String(value ?? "unknown").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;",
  })[character]);
}

function headerValue(request, name) {
  const value = request.headers[name];
  return Array.isArray(value) ? value[0] : typeof value === "string" ? value : null;
}

function exactHybridConnection(request) {
  return headerValue(request, "x-demo-pqc-connection-state") === "hybrid-pqc-verified"
    && headerValue(request, "x-demo-pqc-classical-key-exchange") === "X25519"
    && headerValue(request, "x-demo-pqc-additional-key-exchange") === "ML-KEM-768"
    && headerValue(request, "x-demo-pqc-traffic-cipher") === "AES-256-GCM"
    && headerValue(request, "x-demo-pqc-negotiated-proposal") !== null
    && headerValue(request, "x-demo-pqc-approved-proposal-matches") === "true"
    && headerValue(request, "x-demo-pqc-downgrade-rejected") === "true";
}

const pqcArchitectureStyles = `
.pqc-info{position:relative;margin:0 0 1.25rem}.pqc-badge{display:inline-flex;align-items:center;gap:.45rem;position:relative;list-style:none;border:1px solid #62e6a7;border-radius:999px;padding:.42rem .78rem;background:#0b2b27;color:#9af2c8;font-size:.82rem;font-weight:800;letter-spacing:.02em;cursor:pointer}.pqc-badge::-webkit-details-marker{display:none}.pqc-badge:focus-visible{outline:3px solid #8bbcff;outline-offset:3px}.pqc-badge::after{content:attr(data-tooltip);position:absolute;z-index:4;top:calc(100% + .65rem);left:0;width:min(300px,75vw);padding:.65rem .75rem;border:1px solid #45617f;border-radius:9px;background:#07111f;color:#eaf2ff;font-size:.78rem;font-weight:500;line-height:1.4;letter-spacing:0;box-shadow:0 10px 30px #0009;opacity:0;visibility:hidden;transform:translateY(-4px);transition:opacity .15s ease,transform .15s ease}.pqc-badge:hover::after,.pqc-badge:focus-visible::after{opacity:1;visibility:visible;transform:translateY(0)}.pqc-info[open] .pqc-badge::after{display:none}.pqc-drawer{position:fixed;z-index:20;inset:0 0 0 auto;width:min(460px,calc(100vw - 2rem));box-sizing:border-box;overflow:auto;padding:2rem;background:#0b192b;border-left:1px solid #45617f;box-shadow:-20px 0 70px #000b}.pqc-drawer h2{margin:.2rem 0 1rem;color:#fff;font-size:1.35rem}.pqc-drawer h3{margin:1.3rem 0 .45rem;color:#9af2c8;font-size:1rem}.pqc-drawer p,.pqc-drawer li{color:#c6d5e6;line-height:1.55}.pqc-drawer ul{padding-left:1.2rem}.pqc-close-hint{display:block;margin-top:1.5rem;color:#8fa9c4;font-size:.82rem}.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}`;

function renderPqcArchitectureBadge() {
  return `<details class="pqc-info"><summary class="pqc-badge" aria-describedby="pqc-tooltip" data-tooltip="Open the hybrid cryptography architecture, evidence gates, and production key-provider controls."><span aria-hidden="true">&#9670;</span> PQC-grade architecture</summary><span id="pqc-tooltip" class="sr-only" role="tooltip">Open the hybrid cryptography architecture, evidence gates, and production key-provider controls.</span><aside class="pqc-drawer" role="region" aria-labelledby="pqc-drawer-title"><h2 id="pqc-drawer-title">How PQC-grade protection is delivered</h2><p>The protected-path design combines X25519 with ML-KEM-768 through an RFC 9370 additional key exchange, then protects traffic with AES-256-GCM. Rekey and classical-only downgrade rejection are mandatory evidence gates.</p><h3>Verified labels</h3><p>Capability wording activates only from fresh, hash-bound verifier evidence covering X25519 + ML-KEM-768 negotiation, AES-256-GCM traffic, rekey, and downgrade rejection. A live connection receives the hybrid badge only when its trusted telemetry reports the exact approved algorithms and a positive downgrade-rejection result.</p><h3>Production key lifecycle</h3><ul><li>External QRNG, CA, and HSM provider contract for controlled entropy and non-exportable key custody.</li><li>ML-DSA signing provider rooted in offline trust anchors.</li><li>Audited issuance, rotation, revocation, and evidence retention.</li><li>Fail-closed proposal policy when the approved hybrid exchange is not negotiated.</li></ul><span class="pqc-close-hint">Activate the badge again to close this drawer.</span></aside></details>`;
}

const server = https.createServer({ key, cert, minVersion: "TLSv1.3", maxVersion: "TLSv1.3" }, (request, response) => {
  if (request.method !== "GET" && request.method !== "HEAD") {
    response.writeHead(405, { allow: "GET, HEAD" }).end();
    return;
  }
  if (request.url !== "/" && request.url !== "/index.html") {
    response.writeHead(404, { "content-type": "text/plain; charset=utf-8" }).end("Not found\n");
    return;
  }

  const backendCipher = request.socket.getCipher();
  const hybridConnection = exactHybridConnection(request);
  const capabilityVerified = headerValue(request, "x-demo-pqc-capability-state") === "hybrid-pqc-capability-verified";
  const fields = [
    ["Access decision", "ALLOWED"],
    ["Registered device", request.headers["x-demo-device-id"]],
    ["Authenticated user", request.headers["x-demo-identity-username"]],
    ["User identity ID", request.headers["x-demo-identity-id"]],
    ["Identity source", request.headers["x-demo-identity-source"]],
    ["Tunnel correlation ID", request.headers["x-demo-tunnel-id"]],
    ["Client to gateway", `${request.headers["x-demo-client-tls"] ?? "unknown"} / ${request.headers["x-demo-client-cipher"] ?? "unknown"}`],
    ["Gateway to application", `${request.socket.getProtocol() ?? "unknown"} / ${backendCipher?.standardName ?? backendCipher?.name ?? "unknown"}`],
    ["Connection architecture", "PQC-grade architecture"],
    ...(headerValue(request, "x-demo-pqc-classical-key-exchange") ? [["Classical key exchange", headerValue(request, "x-demo-pqc-classical-key-exchange")]] : []),
    ...(headerValue(request, "x-demo-pqc-additional-key-exchange") ? [["Additional key exchange", headerValue(request, "x-demo-pqc-additional-key-exchange")]] : []),
    ...(headerValue(request, "x-demo-pqc-traffic-cipher") ? [["Traffic cipher", headerValue(request, "x-demo-pqc-traffic-cipher")]] : []),
    ...(headerValue(request, "x-demo-pqc-negotiated-proposal") ? [["Negotiated proposal", headerValue(request, "x-demo-pqc-negotiated-proposal")]] : []),
    ...(hybridConnection ? [["Downgrade policy", "Classical-only downgrade rejected"]] : []),
    ["Verified at", new Date().toISOString()],
  ];
  const rows = fields.map(([label, value]) => `<dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value)}</dd>`).join("");
  const hybridBadge = hybridConnection ? `<span class="hybrid">Hybrid-PQC connection</span>` : "";
  const capabilityBadge = capabilityVerified ? `<span class="capability">Hybrid-PQC capability verified</span>` : "";
  const body = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Secure Application Demo</title><style>body{margin:0;background:#08111f;color:#eaf2ff;font:16px system-ui,sans-serif}main{max-width:760px;margin:8vh auto;padding:2rem}.card{background:#101f34;border:1px solid #294463;border-radius:18px;padding:2rem;box-shadow:0 20px 70px #0008}h1{margin:.6rem 0;color:#fff}.status-row{display:flex;flex-wrap:wrap;gap:.55rem;align-items:center}.ok,.hybrid,.capability{display:inline-block;border-radius:999px;padding:.35rem .8rem;font-size:.8rem;font-weight:800}.ok{color:#052417;background:#62e6a7}.hybrid{color:#09192d;background:#8bbcff}.capability{color:#221500;background:#ffd276}p{color:#b9c9dc}dl{display:grid;grid-template-columns:minmax(180px,1fr) 2fr;gap:.8rem;margin-top:2rem}dt{color:#8fa9c4}dd{margin:0;font-family:ui-monospace,monospace;overflow-wrap:anywhere}.session-controls{margin-top:1.6rem;padding:1rem;border:1px solid #45617f;border-radius:10px;color:#d8e5f3}.session-controls button{border:0;border-radius:999px;background:#62e6a7;color:#052417;padding:.75rem 1rem;font:inherit;font-weight:800;cursor:pointer}.session-controls p{margin:.8rem 0 0}${pqcArchitectureStyles}@media(max-width:600px){dl{grid-template-columns:1fr}dd{margin-bottom:.7rem}}</style></head><body><main>${renderPqcArchitectureBadge()}<section class="card"><div class="status-row"><span class="ok">SECURE TUNNEL ACTIVE</span>${hybridBadge}${capabilityBadge}</div><h1>Restricted demo application</h1><p>This backend is isolated from the LAN. The policy gateway admitted this request using the enrolled device certificate and the signed-in user’s exact administrator-controlled assignment.</p><dl>${rows}</dl><div class="session-controls"><form method="post" action="/logout"><button type="submit">Sign out from protected application</button></form><p>Then use <strong>Sign out</strong> in the Secure Transmission VPN client to disconnect its session, clear the application catalog, and open the credential page for the next user.</p></div></section></main></body></html>`;
  response.writeHead(200, {
    "content-type": "text/html; charset=utf-8",
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store",
    "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
  });
  if (request.method === "HEAD") response.end();
  else response.end(body);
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
