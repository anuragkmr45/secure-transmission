#!/usr/bin/env node
import http from "node:http";
import https from "node:https";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import {
  HEXDNS_BASE_PATH,
  createHexDnsProvider,
} from "../internal/dns/hexdns/client.js";
import { redactError, redactObject } from "../internal/logging/redaction.js";
import { createSecureTransportPlan } from "../internal/transport/transport.js";

const DEFAULT_HANDOFF_PATH = "/tmp/hexshield-s17d/hexdns-s17d-handoff.json";
const DEFAULT_OUTPUT_PATH = "/tmp/hexshield-s17d/hexshield-s17d-dns01-diagnostic-result.json";
const CHECK_RETRY_DELAY_MS = 2000;
const DEFAULT_TIMEOUT_SECONDS = 120;

async function main() {
  const handoffPath = resolveAllowedS17dPath(process.argv[2] ?? DEFAULT_HANDOFF_PATH, "handoff");
  const outputPath = resolveAllowedS17dPath(process.argv[3] ?? DEFAULT_OUTPUT_PATH, "output");
  const handoff = readJson(handoffPath);
  const context = buildContext(handoff);
  const rawChallengeValue = randomBytes(32).toString("base64url");
  const knownSensitiveValues = [rawChallengeValue, readFileSync(context.tokenFile, "utf8").trim()];
  const directCalls = [];
  const adapterCalls = [];
  const directApi = createDirectManagerApi(context, directCalls);
  const adapterFetch = createManagerFetch(context, adapterCalls);
  const provider = createHexDnsProvider(context.hexShieldConfig, {
    fetchImpl: adapterFetch,
  });
  const commonRequest = {
    zone: context.zone,
    fqdn: context.testFqdn,
    challengeFqdn: context.challengeFqdn,
    ttl: context.ttlSeconds,
    timeoutSeconds: context.timeoutSeconds,
  };

  const direct = await runDirectFlow(directApi, {
    ...commonRequest,
    value: rawChallengeValue,
    expectedValue: rawChallengeValue,
    idempotencyPrefix: "s17d-direct",
  }, knownSensitiveValues);
  const adapter = await runAdapterFlow(provider, {
    ...commonRequest,
    value: rawChallengeValue,
    expectedValue: rawChallengeValue,
    idempotencyPrefix: "s17d-adapter",
  }, knownSensitiveValues);
  const comparison = comparePayloads(directCalls, adapterCalls);
  const result = redactObject({
    ok: direct.ok === true && adapter.ok === true,
    slice: "S17D",
    diagnostic: "hexdns-dns01-propagation",
    managerApiUrl: context.managerApiUrl,
    dockerNetwork: context.dockerNetwork,
    transport: "https-mtls",
    serverCertificateVerifiedByNodeTls: direct.capabilities === "PASS" && adapter.capabilities === "PASS",
    sanVerifiedByNodeTls: direct.capabilities === "PASS" && adapter.capabilities === "PASS",
    mtlsClientCertificateUsed: context.clientCertExists && context.clientKeyExists,
    noInsecureTlsBypass: true,
    challengeFqdn: context.challengeFqdn,
    zone: context.zone,
    ttlSeconds: context.ttlSeconds,
    timeoutSeconds: context.timeoutSeconds,
    valueFingerprint: fingerprint(rawChallengeValue),
    directManagerApiFlow: direct,
    hexShieldAdapterFlow: adapter,
    payloadComparison: comparison,
    managerApiCalls: {
      direct: directCalls,
      adapter: adapterCalls,
    },
    l4StepCaE2e: "PENDING/BLOCKED",
  }, { knownSensitiveValues });

  assertNoSensitiveLeak(result, knownSensitiveValues);
  mkdirSync(dirname(outputPath), { recursive: true });
  writeFileSync(outputPath, `${JSON.stringify(result, null, 2)}\n`);
  console.log(JSON.stringify({
    ok: result.ok,
    outputPath: printableS17dPath(outputPath),
    directManagerApiFlow: result.directManagerApiFlow.status,
    hexShieldAdapterFlow: result.hexShieldAdapterFlow.status,
    dns01Present: adapter.present,
    dns01Check: adapter.check,
    dns01Cleanup: adapter.cleanup,
    l4StepCaE2e: result.l4StepCaE2e,
  }, null, 2));
  process.exitCode = result.ok ? 0 : 1;
}

function buildContext(handoff) {
  const l3 = handoff.network_readiness?.L3_production_secure ?? {};
  const managerApiUrl = handoff.hexdns?.manager_api_url_production_secure ??
    handoff.hexdns?.manager_api_url ??
    l3.url;
  const tokenFile = handoff.hexdns?.token_file;
  const trustBundlePath = l3.trust_bundle_path;
  const clientCertPath = l3.client_cert_path;
  const clientKeyPath = l3.client_key_path;
  const zone = handoff.hexdns?.allowed_zone;
  const testFqdn = handoff.hexdns?.test_fqdn;
  const challengeFqdn = handoff.hexdns?.challenge_fqdn;
  const dockerNetwork = handoff.hexdns?.docker_network ?? l3.docker_network;
  const timeoutSeconds = Number.parseInt(process.env.S17D_DNS01_TIMEOUT_SECONDS ?? "", 10) ||
    DEFAULT_TIMEOUT_SECONDS;

  assertCondition(l3.status === "PASS", "L3_production_secure.status must be PASS");
  assertCondition(managerApiUrl === "https://hexdns-manager.lab.internal:8443", "unexpected L3 Manager API URL");
  assertCondition(new URL(managerApiUrl).protocol === "https:", "L3 Manager API URL must use HTTPS");
  assertFile(tokenFile, "token file");
  assertFile(trustBundlePath, "trust bundle");
  assertFile(clientCertPath, "client certificate");
  assertFile(clientKeyPath, "client key");
  assertCondition(Boolean(zone), "allowed zone is required");
  assertCondition(Boolean(testFqdn), "test FQDN is required");
  assertCondition(Boolean(challengeFqdn), "challenge FQDN is required");

  const endpoint = new URL(managerApiUrl);
  const hexShieldConfig = {
    hex_shield: {
      version: "v1alpha1",
      app_id: "s17d-hexdns-diagnostic",
      environment: "prod",
      profile: "mtls-service",
      tls_policy: {
        min_version: "TLS1.3",
        verify_server_name: true,
        rejectUnauthorized: true,
      },
      mtls: {
        enabled: true,
        client_auth: "required",
        cert_file: clientCertPath,
        key_file: clientKeyPath,
        ca_file: trustBundlePath,
      },
      dns: {
        provider: "hexdns",
        manager_api_url: managerApiUrl,
        auth: {
          type: "service_account_token",
          token_file: tokenFile,
        },
        zones: [zone],
        acme_dns01: {
          ttl_seconds: 60,
          propagation_timeout_seconds: timeoutSeconds,
          cleanup_stale_older_than_seconds: 3600,
        },
      },
    },
  };
  const transportPlan = createSecureTransportPlan({
    environment: "prod",
    profile: "mtls-service",
    endpointUrl: managerApiUrl,
    timeoutMs: 30000,
    tls: {
      minVersion: "TLS1.3",
      verifyServerName: true,
      rejectUnauthorized: true,
      caFile: trustBundlePath,
      serverName: endpoint.hostname,
    },
    mtls: {
      enabled: true,
      clientAuth: "required",
      certFile: clientCertPath,
      keyFile: clientKeyPath,
      caFile: trustBundlePath,
    },
    auth: {
      tokenFile,
      scheme: "Bearer",
    },
  }, { idempotencyPrefix: "s17d-diagnostic" });

  return {
    managerApiUrl,
    tokenFile,
    trustBundlePath,
    clientCertPath,
    clientKeyPath,
    clientCertExists: existsSync(clientCertPath),
    clientKeyExists: existsSync(clientKeyPath),
    zone,
    testFqdn,
    challengeFqdn,
    dockerNetwork,
    ttlSeconds: 60,
    timeoutSeconds,
    hexShieldConfig,
    transportPlan,
  };
}

function resolveAllowedS17dPath(path, label) {
  const absolute = resolve(path);
  const repoRoot = fileURLToPath(new URL("..", import.meta.url));
  const relativePath = relative(repoRoot, absolute);
  const insideRepoEvidence = !relativePath.startsWith("..") &&
    !relativePath.includes(`..${sep}`) &&
    relativePath.startsWith(`evidence${sep}execution${sep}`);
  const insideTmpHandoff = absolute === "/tmp/hexshield-s17d" ||
    absolute.startsWith("/tmp/hexshield-s17d/") ||
    absolute === "/private/tmp/hexshield-s17d" ||
    absolute.startsWith("/private/tmp/hexshield-s17d/");
  if (!insideRepoEvidence && !insideTmpHandoff) {
    throw new Error(`S17D ${label} path must be under /tmp/hexshield-s17d or evidence/execution.`);
  }
  return absolute;
}

function printableS17dPath(path) {
  const absolute = resolve(path);
  const repoRoot = fileURLToPath(new URL("..", import.meta.url));
  const relativePath = relative(repoRoot, absolute);
  if (!relativePath.startsWith("..") && !relativePath.includes(`..${sep}`)) {
    return relativePath;
  }
  if (absolute.startsWith("/tmp/hexshield-s17d/") || absolute.startsWith("/private/tmp/hexshield-s17d/")) {
    return absolute.replace(/^\/private\/tmp\//, "/tmp/");
  }
  return "S17D_EXTERNAL_PATH";
}

function createDirectManagerApi(context, callLog) {
  const fetchImpl = createManagerFetch(context, callLog);
  return {
    async capabilities() {
      return fetchJson(fetchImpl, "GET", "/capabilities");
    },
    async present(request) {
      return fetchJson(fetchImpl, "POST", "/present", {
        zone: withDot(request.zone),
        fqdn: withDot(request.fqdn),
        challenge_fqdn: withDot(request.challengeFqdn),
        value: request.value,
        ttl: request.ttl,
        request_id: request.idempotencyKey,
      }, request.idempotencyKey);
    },
    async check(request) {
      return fetchJson(fetchImpl, "POST", "/check", {
        zone: withDot(request.zone),
        challenge_fqdn: withDot(request.challengeFqdn),
        expected_value: request.expectedValue,
        timeout_seconds: request.timeoutSeconds,
        request_id: request.idempotencyKey,
      }, request.idempotencyKey);
    },
    async cleanup(request) {
      return fetchJson(fetchImpl, "POST", "/cleanup", {
        zone: withDot(request.zone),
        challenge_fqdn: withDot(request.challengeFqdn),
        value: request.value,
        request_id: request.idempotencyKey,
      }, request.idempotencyKey);
    },
  };
}

function createManagerFetch(context, callLog) {
  return async (url, requestOptions = {}) => {
    const method = requestOptions.method ?? "GET";
    recordCall(callLog, url, requestOptions);
    const response = await nodeRequest(url, {
      method,
      headers: {
        ...context.transportPlan.headers,
        ...(requestOptions.headers ?? {}),
      },
      body: requestOptions.body,
      agentOptions: context.transportPlan.agentOptions,
      timeoutMs: context.transportPlan.timeoutMs,
    });
    return response;
  };
}

async function fetchJson(fetchImpl, method, path, body, idempotencyKey) {
  const headers = {
    accept: "application/json",
  };
  if (body !== undefined) {
    headers["content-type"] = "application/json";
  }
  if (idempotencyKey) {
    headers["Idempotency-Key"] = idempotencyKey;
  }
  const response = await fetchImpl(`${HEXDNS_BASE_PATH}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const parsed = await response.json();
  if (!response.ok) {
    const error = new Error("HexDNS Manager API request failed");
    error.code = `http_${response.status}`;
    error.status = response.status;
    error.response = parsed;
    throw error;
  }
  return parsed;
}

function nodeRequest(url, options) {
  const endpoint = new URL(url, "https://hexdns-manager.lab.internal:8443");
  const secure = endpoint.protocol === "https:";
  const requestModule = secure ? https : http;
  const body = options.body;
  const headers = {
    ...options.headers,
  };

  if (body !== undefined && !Object.hasOwn(headers, "content-length")) {
    headers["content-length"] = Buffer.byteLength(String(body));
  }

  return new Promise((resolve, reject) => {
    const request = requestModule.request({
      protocol: endpoint.protocol,
      hostname: endpoint.hostname,
      port: endpoint.port || (secure ? 443 : 80),
      path: `${endpoint.pathname}${endpoint.search}`,
      method: options.method,
      headers,
      timeout: options.timeoutMs,
      ...options.agentOptions,
      rejectUnauthorized: true,
      servername: endpoint.hostname,
    }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => {
        const bodyText = Buffer.concat(chunks).toString("utf8");
        resolve({
          ok: response.statusCode >= 200 && response.statusCode < 300,
          status: response.statusCode,
          headers: {
            get(name) {
              const value = response.headers[String(name).toLowerCase()];
              return Array.isArray(value) ? value.join(", ") : value;
            },
          },
          async json() {
            return bodyText ? JSON.parse(bodyText) : {};
          },
          async text() {
            return bodyText;
          },
        });
      });
    });

    request.on("timeout", () => {
      request.destroy(new Error("HexDNS Manager API request timed out"));
    });
    request.on("error", reject);
    if (body !== undefined) {
      request.write(body);
    }
    request.end();
  });
}

async function runDirectFlow(api, request, knownSensitiveValues) {
  const result = initialFlowResult("direct-manager-api");
  const requests = flowRequests(request);
  try {
    await api.capabilities();
    result.capabilities = "PASS";
    await api.present(requests.present);
    result.present = "PASS";
    result.checkAttempts = await checkDirectUntilPropagated(api, requests.check);
    result.check = "PASS";
    result.status = "PASS";
    result.ok = true;
  } catch (error) {
    result.status = "FAIL";
    result.error = safeError(error, knownSensitiveValues);
  } finally {
    if (result.present === "PASS") {
      try {
        await api.cleanup(requests.cleanup);
        result.cleanup = "PASS";
      } catch (error) {
        result.cleanup = "FAIL";
        result.cleanupError = safeError(error, knownSensitiveValues);
      }
    }
  }
  return result;
}

async function runAdapterFlow(provider, request, knownSensitiveValues) {
  const result = initialFlowResult("hexshield-adapter");
  const requests = flowRequests(request);
  try {
    await provider.capabilities();
    result.capabilities = "PASS";
    await provider.present(requests.present);
    result.present = "PASS";
    const check = await provider.check(requests.check);
    result.checkAttempts = check.attempts;
    result.check = "PASS";
    result.status = "PASS";
    result.ok = true;
  } catch (error) {
    result.status = "FAIL";
    result.error = safeError(error, knownSensitiveValues);
  } finally {
    if (result.present === "PASS") {
      try {
        await provider.cleanup(requests.cleanup);
        result.cleanup = "PASS";
      } catch (error) {
        result.cleanup = "FAIL";
        result.cleanupError = safeError(error, knownSensitiveValues);
      }
    }
  }
  return result;
}

async function checkDirectUntilPropagated(api, request) {
  const startedAt = Date.now();
  const deadline = startedAt + request.timeoutSeconds * 1000;
  let attempts = 0;
  while (true) {
    attempts += 1;
    const remainingSeconds = Math.max(1, Math.ceil((deadline - Date.now()) / 1000));
    const body = await api.check({
      ...request,
      timeoutSeconds: remainingSeconds,
    });
    if (managerPayload(body).propagated === true) {
      return attempts;
    }
    if (Date.now() >= deadline) {
      const error = new Error("HexDNS DNS-01 propagation check failed");
      error.code = "hexdns_dns01_not_propagated";
      error.retryable = true;
      error.attempts = attempts;
      error.response = body;
      throw error;
    }
    await sleep(Math.min(CHECK_RETRY_DELAY_MS, Math.max(0, deadline - Date.now())));
  }
}

function flowRequests(request) {
  const presentId = `${request.idempotencyPrefix}-present-${randomBytes(4).toString("hex")}`;
  const checkId = `${request.idempotencyPrefix}-check-${randomBytes(4).toString("hex")}`;
  const cleanupId = `${request.idempotencyPrefix}-cleanup-${randomBytes(4).toString("hex")}`;
  return {
    present: {
      zone: request.zone,
      fqdn: request.fqdn,
      challengeFqdn: request.challengeFqdn,
      value: request.value,
      ttl: request.ttl,
      idempotencyKey: presentId,
    },
    check: {
      zone: request.zone,
      challengeFqdn: request.challengeFqdn,
      expectedValue: request.expectedValue,
      timeoutSeconds: request.timeoutSeconds,
      idempotencyKey: checkId,
    },
    cleanup: {
      zone: request.zone,
      challengeFqdn: request.challengeFqdn,
      value: request.value,
      idempotencyKey: cleanupId,
    },
  };
}

function comparePayloads(directCalls, adapterCalls) {
  const directByOperation = operationPayloads(directCalls);
  const adapterByOperation = operationPayloads(adapterCalls);
  return ["present", "check", "cleanup"].map((operation) => ({
    operation,
    equivalentNonSecretFields: compareNonSecretPayload(
      directByOperation.get(operation),
      adapterByOperation.get(operation),
    ),
  }));
}

function operationPayloads(calls) {
  const output = new Map();
  for (const call of calls) {
    if (call.operation && call.payload) {
      output.set(call.operation, call.payload);
    }
  }
  return output;
}

function compareNonSecretPayload(left, right) {
  if (!left || !right) {
    return false;
  }
  const fields = ["zone", "fqdn", "challenge_fqdn", "ttl", "timeout_seconds", "valueFingerprint"];
  return fields.every((field) => left[field] === right[field]);
}

function recordCall(callLog, url, requestOptions) {
  const endpoint = new URL(url, "https://hexdns-manager.lab.internal:8443");
  const operation = endpoint.pathname.split("/").pop();
  const body = requestOptions.body ? JSON.parse(requestOptions.body) : undefined;
  callLog.push({
    operation,
    method: requestOptions.method ?? "GET",
    path: endpoint.pathname,
    requestId: requestOptions.headers?.["Idempotency-Key"] ?? body?.request_id,
    payload: body ? safePayload(body) : undefined,
  });
}

function safePayload(body) {
  const value = body.value ?? body.expected_value;
  return {
    zone: body.zone,
    fqdn: body.fqdn,
    challenge_fqdn: body.challenge_fqdn,
    ttl: body.ttl,
    timeout_seconds: body.timeout_seconds,
    request_id: body.request_id,
    valueFingerprint: value ? fingerprint(value) : undefined,
  };
}

function initialFlowResult(name) {
  return {
    name,
    status: "NOT_RUN",
    ok: false,
    capabilities: "NOT_RUN",
    present: "NOT_RUN",
    check: "NOT_RUN",
    cleanup: "NOT_RUN",
  };
}

function safeError(error, knownSensitiveValues) {
  const safe = typeof error.toJSON === "function" ? error.toJSON() : redactError(error, { knownSensitiveValues });
  return redactObject({
    ...safe,
    code: error.code ?? safe.code,
    status: error.status ?? safe.status,
    retryable: error.retryable ?? safe.retryable,
    attempts: error.attempts,
    response: error.response,
  }, { knownSensitiveValues });
}

function managerPayload(body = {}) {
  return body?.data && typeof body.data === "object" ? body.data : body;
}

function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

function assertFile(path, label) {
  assertCondition(typeof path === "string" && existsSync(path), `${label} does not exist`);
}

function assertCondition(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

function withDot(value) {
  return value.endsWith(".") ? value : `${value}.`;
}

function fingerprint(value) {
  return createHash("sha256").update(value).digest("hex").slice(0, 12);
}

function assertNoSensitiveLeak(value, knownSensitiveValues) {
  const text = JSON.stringify(value);
  for (const sensitive of knownSensitiveValues) {
    if (sensitive && text.includes(sensitive)) {
      throw new Error("diagnostic output included sensitive material");
    }
  }
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) {
    throw new Error("diagnostic output included private key material");
  }
}

function sleep(ms) {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

main().catch((error) => {
  console.error(JSON.stringify({
    ok: false,
    error: redactError(error),
  }, null, 2));
  process.exitCode = 1;
});
