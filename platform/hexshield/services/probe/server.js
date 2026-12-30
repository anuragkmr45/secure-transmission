#!/usr/bin/env node
import http from "node:http";
import https from "node:https";
import { readFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { createProbeAuthHeaders, loadProbeAuthConfig } from "./auth.js";
import { redactObject, safePublicErrorCode } from "../../internal/logging/redaction.js";

const port = Number(process.env.PORT ?? 8084);
const apiBaseUrl = process.env.HEXSHIELD_PROBE_API_BASE_URL ?? "http://hexshield-api:8080";
const gatewayHost = process.env.HEXSHIELD_PROBE_GATEWAY_HOST ?? "envoy-gateway-a";
const gatewayPort = Number(process.env.HEXSHIELD_PROBE_GATEWAY_PORT ?? 9443);
const rootCaPath = process.env.HEXSHIELD_PROBE_ROOT_CA ?? "/step-ca/certs/root_ca.crt";
const domain = process.env.HEXSHIELD_PROBE_DOMAIN ?? "app.hexshield.test";
const xdsStateUrl = process.env.HEXSHIELD_PROBE_XDS_STATE_URL ?? "https://hexshield-xds:8083/state";
const xdsServername = process.env.HEXSHIELD_PROBE_XDS_SERVERNAME ?? "xds.hexshield.test";
const expectedXdsVersion = process.env.HEXSHIELD_PROBE_EXPECTED_XDS_VERSION ?? "gateway-a-v1";
const sdsStateUrl = process.env.HEXSHIELD_PROBE_SDS_STATE_URL ?? "https://hexshield-sds:8087/state";
const controlCertPath = process.env.HEXSHIELD_PROBE_CONTROL_CERT;
const controlKeyPath = process.env.HEXSHIELD_PROBE_CONTROL_KEY;
const sdsServername = process.env.HEXSHIELD_PROBE_SDS_SERVERNAME ?? "sds.hexshield.test";
const DEFAULT_RUN_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_CONCURRENT_RUNS = 1;

export function createServer({ env = process.env, probeRunner = runProbe } = {}) {
  const config = normalizeProbeServerConfig(env);
  let activeRuns = 0;

  return http.createServer(async (request, response) => {
    try {
      if (request.method === "GET" && request.url === "/healthz") {
        return sendJson(response, 200, { ok: true, service: "hexshield-probe" });
      }
      const runOnce = parseRunOnceRequest(request.url, config.defaultDomain);
      if (request.method === "POST" && runOnce.matched) {
        if (!runOnce.ok) {
          return sendJson(response, 400, { ok: false, error: runOnce.error });
        }
        if (activeRuns >= config.maxConcurrentRuns) {
          return sendJson(response, 429, { ok: false, error: "probe_run_concurrency_limit" });
        }
        activeRuns += 1;
        const probeRun = Promise.resolve()
          .then(() => probeRunner({ probeDomain: runOnce.probeDomain }))
          .finally(() => {
            activeRuns -= 1;
          });
        const result = await waitForProbeDeadline(probeRun, config.runTimeoutMs);
        if (result.timedOut) {
          return sendJson(response, 504, { ok: false, error: "probe_run_timeout" });
        }
        return sendJson(response, result.ok ? 202 : 502, result);
      }
      return sendJson(response, 404, { error: "not found" });
    } catch (error) {
      return sendJson(response, 500, { ok: false, error: "probe_failed", code: safePublicErrorCode(error?.code) });
    }
  });
}

function waitForProbeDeadline(probeRun, timeoutMs) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      resolve({ timedOut: true });
    }, timeoutMs);
    probeRun.then(
      (value) => {
        clearTimeout(timer);
        resolve({ timedOut: false, ...(value ?? {}) });
      },
      (error) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}

export async function runProbe({
  apiBase = apiBaseUrl,
  caPath = rootCaPath,
  env = process.env,
  authConfig,
  caMaterial,
  controlCertificate,
  controlPrivateKey,
  probeDomain = domain,
  xdsStateEndpoint = xdsStateUrl,
  sdsStateEndpoint = sdsStateUrl,
  gatewayRequestFn = gatewayRequest,
  stateRequestFn = stateJson,
} = {}) {
  const probeAuth = authConfig ?? await loadProbeAuthConfig(env);
  if (!probeAuth.configured) {
    return { ok: false, error: "probe_authentication_not_configured" };
  }
  const apiEndpoint = normalizeProbeEndpoint(apiBase, {
    label: "probe_api_base",
    allowedProtocols: new Set(["http:", "https:"]),
    exactPath: "/",
  });
  if (!apiEndpoint.ok) {
    return { ok: false, error: apiEndpoint.code };
  }
  const xdsEndpoint = normalizeProbeEndpoint(xdsStateEndpoint, {
    label: "probe_xds_state_url",
    allowedProtocols: new Set(["https:"]),
    exactPath: "/state",
  });
  if (!xdsEndpoint.ok) {
    return { ok: false, error: xdsEndpoint.code };
  }
  const sdsEndpoint = normalizeProbeEndpoint(sdsStateEndpoint, {
    label: "probe_sds_state_url",
    allowedProtocols: new Set(["https:"]),
    exactPath: "/state",
  });
  if (!sdsEndpoint.ok) {
    return { ok: false, error: sdsEndpoint.code };
  }

  const targetCorrelationId = `probe-target-${randomUUID()}`;
  const targetResponse = await apiJson(
    apiEndpoint.url,
    "GET",
    `/api/v1/probe-target?domain=${encodeURIComponent(probeDomain)}`,
    undefined,
    { authConfig: probeAuth, correlationId: targetCorrelationId },
  );
  const app = targetResponse.body.probe_target;
  if (!app) {
    return { ok: false, error: "application_not_found" };
  }

  const [ca, controlCert, controlKey] = await Promise.all([
    caMaterial ?? readFile(caPath, "utf8"),
    controlCertificate ?? readOptionalFile(controlCertPath),
    controlPrivateKey ?? readOptionalFile(controlKeyPath),
  ]);
  const [gateway, xdsState, sdsState] = await Promise.all([
    gatewayRequestFn(ca, { probeDomain: app.domain, targetHost: gatewayHost, targetPort: gatewayPort, requestPath: app.health_check_path ?? "/" }),
    stateRequestFn(xdsEndpoint.url.toString(), { ca, cert: controlCert, key: controlKey, servername: xdsServername }),
    stateRequestFn(sdsEndpoint.url.toString(), { ca, cert: controlCert, key: controlKey, servername: sdsServername }),
  ]);
  const body = typeof gateway.body === "object" ? gateway.body : {};
  const gatewayCertificate = safeGatewayCertificate(gateway.peerCertificate);
  const xds = summarizeXdsState(xdsState.body);
  const sds = summarizeSdsState(sdsState.body, app.domain);
  const transportMode = backendTransportMode(app);
  const expectedXds = app.expected_xds_snapshot_version ?? expectedXdsVersion;
  const expectedSds = app.expected_sds_gateway_secret_version ?? null;
  const gatewayStatusOk = successfulGatewayStatus(gateway.statusCode);
  const checks = {
    tls_ok: gatewayStatusOk && gateway.authorized === true,
    certificate_chain_ok: gateway.authorized === true,
    certificate_san_ok: certificateHasDnsSan(gateway.peerCertificate, app.domain),
    certificate_not_expired: certificateNotExpired(gateway.peerCertificate),
    exact_sni_authority_ok: body.host ? body.host === probeDomain : gatewayStatusOk,
    backend_mtls_authorized: transportMode === "MTLS"
      ? body.client_authorized === true && body.client_subject === expectedGatewayClientSubject(app)
      : true,
    identity_headers_sanitized: Object.hasOwn(body, "client_cert_header_present")
      ? body.client_cert_header_present === false
      : transportMode !== "MTLS",
    access_policy_authorized: Object.hasOwn(body, "policy_authorized")
      ? body.policy_authorized === true
      : transportMode !== "MTLS",
    xds_generation_ok: xds.version === expectedXds,
    sds_secret_version_ok: expectedSds
      ? sds.gateway_secret_version === expectedSds
      : typeof sds.gateway_secret_version === "string" && sds.gateway_secret_version.startsWith(`${app.gateway_cluster ?? "gateway-a"}-sds-`),
  };
  const correlationId = `cp3-probe-${randomUUID()}`;
  const probeResult = {
    result: Object.values(checks).every(Boolean) ? "PASS" : "FAIL",
    application_domain: app.domain,
    generation: app.current_generation,
    correlation_id: correlationId,
    status_code: gateway.statusCode,
    backend_service: body.service ?? null,
    backend_client_subject: body.client_subject ?? null,
    gateway_certificate: gatewayCertificate,
    xds,
    sds,
    checks,
  };
  const recorded = await apiJson(apiEndpoint.url, "POST", `/api/v1/applications/${app.id}/probe-results`, probeResult, {
    authConfig: probeAuth,
    correlationId,
  });
  return {
    ok: recorded.statusCode === 202 && recorded.body.activation?.status === "ACTIVE",
    probe_result: probeResult.result,
    record_status: recorded.statusCode,
    activation_status: recorded.body.activation?.status,
    application_id: app.id,
    generation: app.current_generation,
    gateway_certificate: gatewayCertificate,
    xds,
    sds,
    checks,
  };
}

function gatewayRequest(ca, { probeDomain = domain, targetHost = gatewayHost, targetPort = gatewayPort, requestPath = "/probe" } = {}) {
  return new Promise((resolve, reject) => {
    let requestSocket = null;
    let securePeerCertificate = null;
    let secureAuthorized = null;
    let secureAuthorizationError = null;
    let secureProtocol = null;
    const request = https.request({
      method: "GET",
      hostname: targetHost,
      port: targetPort,
      path: normalizeGatewayProbePath(requestPath),
      servername: probeDomain,
      ca,
      agent: new https.Agent({ keepAlive: false, maxCachedSessions: 0 }),
      headers: {
        host: probeDomain,
        "x-forwarded-client-cert": "By=spoofed;Hash=spoofed",
        "x-hexshield-user": "spoofed",
        "x-hexshield-device": "spoofed",
        "x-hexshield-workload": "spoofed",
      },
    }, async (response) => {
      const tlsSocket = response.socket ?? requestSocket;
      const responsePeerCertificate = tlsSocket?.getPeerCertificate?.(true);
      const peerCertificate = hasCertificateDetails(responsePeerCertificate)
        ? responsePeerCertificate
        : securePeerCertificate;
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8");
      let body = text;
      try {
        body = JSON.parse(text);
      } catch {
        // Preserve non-JSON failure bodies as plain text.
      }
      resolve({
        statusCode: response.statusCode,
        body,
        authorized: (tlsSocket?.authorized ?? secureAuthorized) === true,
        authorizationError: tlsSocket?.authorizationError ?? secureAuthorizationError ?? null,
        protocol: tlsSocket?.getProtocol?.() ?? secureProtocol ?? null,
        peerCertificate,
      });
    });
    request.on("socket", (socket) => {
      requestSocket = socket;
      socket.once?.("secureConnect", () => {
        securePeerCertificate = socket.getPeerCertificate?.(true) ?? null;
        secureAuthorized = socket.authorized;
        secureAuthorizationError = socket.authorizationError ?? null;
        secureProtocol = socket.getProtocol?.() ?? null;
      });
    });
    request.on("error", reject);
    request.end();
  });
}

function successfulGatewayStatus(statusCode) {
  return Number.isInteger(statusCode) && statusCode >= 200 && statusCode < 400;
}

function normalizeGatewayProbePath(value) {
  const text = String(value ?? "/").trim();
  return text.startsWith("/") && !text.includes("?") && !text.includes("#") ? text : "/";
}

function stateJson(url, { ca = null, cert = null, key = null, servername = null } = {}) {
  const endpoint = normalizeProbeEndpoint(url, {
    label: "probe_state_url",
    allowedProtocols: new Set(["https:"]),
    exactPath: "/state",
  });
  if (!endpoint.ok) {
    return Promise.resolve({ statusCode: 0, body: { error: endpoint.code } });
  }
  const parsed = endpoint.url;
  return new Promise((resolve, reject) => {
    const request = https.request({
      method: "GET",
      hostname: parsed.hostname,
      port: parsed.port || 443,
      path: parsed.pathname,
      ca,
      cert,
      key,
      servername: servername ?? parsed.hostname,
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8");
      resolve({ statusCode: response.statusCode, body: text ? JSON.parse(text) : {} });
    });
    request.on("error", reject);
    request.end();
  });
}

async function readOptionalFile(path) {
  return path ? readFile(path) : null;
}

function apiJson(baseUrl, method, path, body, { authConfig, correlationId } = {}) {
  const endpoint = baseUrl instanceof URL
    ? { ok: true, url: baseUrl }
    : normalizeProbeEndpoint(baseUrl, {
        label: "probe_api_base",
        allowedProtocols: new Set(["http:", "https:"]),
        exactPath: "/",
      });
  if (!endpoint.ok) {
    return Promise.resolve({ statusCode: 0, body: { error: endpoint.code } });
  }
  const url = new URL(path, endpoint.url);
  const client = url.protocol === "https:" ? https : http;
  return new Promise((resolve, reject) => {
    const payload = body ? Buffer.from(JSON.stringify(body)) : undefined;
    const authHeaders = createProbeAuthHeaders({
      config: authConfig,
      method,
      path: `${url.pathname}${url.search}`,
      body: payload ?? Buffer.alloc(0),
      correlationId,
    });
    const request = client.request({
      method,
      hostname: url.hostname,
      port: url.port || (url.protocol === "https:" ? 443 : 80),
      path: `${url.pathname}${url.search}`,
      headers: {
        ...(payload ? {
          "content-type": "application/json",
          "content-length": payload.length,
        } : {}),
        ...authHeaders,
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
    if (payload) {
      request.write(payload);
    }
    request.end();
  });
}

function normalizeProbeEndpoint(value, { label, allowedProtocols, exactPath }) {
  let url;
  try {
    url = new URL(String(value));
  } catch {
    return { ok: false, code: `${label}_invalid` };
  }
  if (!allowedProtocols.has(url.protocol)) {
    return { ok: false, code: `${label}_protocol_invalid` };
  }
  if (url.username || url.password) {
    return { ok: false, code: `${label}_credentials_forbidden` };
  }
  if (url.search) {
    return { ok: false, code: `${label}_query_forbidden` };
  }
  if (url.hash) {
    return { ok: false, code: `${label}_fragment_forbidden` };
  }
  if (url.pathname !== exactPath) {
    return { ok: false, code: `${label}_path_forbidden` };
  }
  return { ok: true, url };
}

function safeGatewayCertificate(certificate = {}) {
  return {
    serial_number: certificate.serialNumber ?? null,
    fingerprint256: certificate.fingerprint256 ?? null,
    subject_alt_name: certificate.subjectaltname ?? null,
    valid_to: certificate.valid_to ?? null,
  };
}

function hasCertificateDetails(certificate) {
  return Boolean(certificate && (
    certificate.serialNumber ||
    certificate.fingerprint256 ||
    certificate.subjectaltname ||
    certificate.valid_to
  ));
}

function certificateHasDnsSan(certificate = {}, expectedDomain) {
  return String(certificate.subjectaltname ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .includes(`DNS:${expectedDomain}`);
}

function certificateNotExpired(certificate = {}, now = new Date()) {
  const validTo = certificate.valid_to ? Date.parse(certificate.valid_to) : NaN;
  return Number.isFinite(validTo) && now.getTime() < validTo;
}

function summarizeXdsState(state = {}) {
  const resources = state.resources ?? {};
  const listenerVersion = acceptedXdsVersion(resources.listeners);
  return {
    version: listenerVersion,
    listener_ack_version: listenerVersion,
    route_ack_version: acceptedXdsVersion(resources.routes),
    cluster_ack_version: acceptedXdsVersion(resources.clusters),
    endpoint_ack_version: acceptedXdsVersion(resources.endpoints),
  };
}

function acceptedXdsVersion(resource = {}) {
  if (resource.last_ack_version) {
    return resource.last_ack_version;
  }
  if (
    resource.last_served_version &&
    !resource.last_nack_version &&
    Number(resource.authenticated_requests ?? 0) > 0
  ) {
    return resource.last_served_version;
  }
  return null;
}

function summarizeSdsState(state = {}, applicationDomain = domain) {
  const secrets = state.secrets ?? {};
  const gateway = secrets[`${applicationDomain}/gateway-server`] ?? {};
  const trust = secrets["hexshield.test/backend-trust-bundle"] ?? {};
  return {
    gateway_secret_version: gateway.last_ack_version ?? gateway.current_version ?? null,
    trust_bundle_version: trust.last_ack_version ?? trust.current_version ?? null,
  };
}

function backendTransportMode(app = {}) {
  const mode = String(app.backend_transport_mode ?? "").trim().toUpperCase().replaceAll("-", "_");
  return ["HTTP_LEGACY", "HTTPS", "MTLS"].includes(mode) ? mode : "MTLS";
}

function expectedGatewayClientSubject(app = {}) {
  const gatewayCluster = String(app.gateway_cluster ?? "gateway-a").trim().toLowerCase();
  return `${gatewayCluster}.hexshield.test`;
}

function sendJson(response, statusCode, body) {
  response.writeHead(statusCode, { "content-type": "application/json" });
  response.end(`${JSON.stringify(redactObject(body))}\n`);
}

function normalizeProbeServerConfig(env) {
  return {
    defaultDomain: normalizeApplicationDomain(env.HEXSHIELD_PROBE_DOMAIN ?? domain) ?? domain,
    runTimeoutMs: boundedInteger(env.HEXSHIELD_PROBE_RUN_TIMEOUT_MS, DEFAULT_RUN_TIMEOUT_MS, 100, 300_000),
    maxConcurrentRuns: boundedInteger(env.HEXSHIELD_PROBE_MAX_CONCURRENT_RUNS, DEFAULT_MAX_CONCURRENT_RUNS, 1, 32),
  };
}

function parseRunOnceRequest(requestUrl, defaultDomain) {
  let url;
  try {
    url = new URL(String(requestUrl ?? ""), "http://hexshield-probe.local");
  } catch {
    return { matched: false };
  }
  if (url.pathname !== "/run-once") {
    return { matched: false };
  }
  const unexpectedParams = [...url.searchParams.keys()].filter((key) => key !== "domain");
  if (unexpectedParams.length > 0) {
    return { matched: true, ok: false, error: "probe_run_query_invalid" };
  }
  const requestedDomain = url.searchParams.get("domain");
  if (requestedDomain === null || requestedDomain.trim() === "") {
    return { matched: true, ok: true, probeDomain: defaultDomain };
  }
  const probeDomain = normalizeApplicationDomain(requestedDomain);
  return probeDomain
    ? { matched: true, ok: true, probeDomain }
    : { matched: true, ok: false, error: "probe_run_domain_invalid" };
}

function normalizeApplicationDomain(value) {
  if (typeof value !== "string") {
    return null;
  }
  const normalized = value.trim().toLowerCase().replace(/\.$/, "");
  return /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(normalized)
    ? normalized
    : null;
}

function boundedInteger(value, fallback, minimum, maximum) {
  const parsed = Number(value ?? fallback);
  if (!Number.isInteger(parsed) || parsed < minimum || parsed > maximum) {
    return fallback;
  }
  return parsed;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  createServer().listen(port, "0.0.0.0", () => {
    console.log(`hexshield-probe listening on ${port}`);
  });
}
