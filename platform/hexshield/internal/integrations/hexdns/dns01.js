import http from "node:http";
import https from "node:https";
import { lstatSync, readFileSync, realpathSync, statSync } from "node:fs";
import { isIP } from "node:net";
import { isAbsolute } from "node:path";

import {
  assertDns01CheckRequest,
  assertDns01CleanupRequest,
  assertDns01CleanupStaleRequest,
  assertDns01PresentRequest,
  assertDnsProvider,
  assertDnsProviderCapabilities,
  DnsProviderError,
  DNS_PROVIDER_OPERATIONS,
  DNS_TXT_RECORD,
} from "../../dns/provider.js";
import { redactObject, redactSensitive } from "../../logging/redaction.js";
import { createIdempotencyKey } from "../../transport/transport.js";

export const HEXDNS_PROVIDER_NAME = "hexdns";
export const HEXDNS_DNS01_BASE_PATH = "/api/v1/integrations/acme-dns01";
const DEFAULT_MANAGER_REQUEST_TIMEOUT_MS = 30_000;
const DEFAULT_CHECK_RETRY_DELAY_MS = 2_000;
const DEFAULT_CHECK_TIMEOUT_SECONDS = 120;

export class HexDnsDns01Error extends DnsProviderError {
  constructor(options = {}) {
    super({
      provider: HEXDNS_PROVIDER_NAME,
      ...options,
    });
    this.name = "HexDnsDns01Error";
  }
}

export function createHexDnsDns01Provider(config = {}, options = {}) {
  const normalized = normalizeHexDnsDns01Config(config, options);
  const fetchImpl = options.fetchImpl ?? createManagerFetch(normalized);
  const retryContext = {
    checkRetryDelayMs: normalizePositiveInteger(
      options.checkRetryDelayMs ?? normalized.checkRetryDelayMs,
      DEFAULT_CHECK_RETRY_DELAY_MS,
    ),
    checkMaxAttempts: normalizeOptionalPositiveInteger(options.checkMaxAttempts ?? normalized.checkMaxAttempts),
    checkTimeoutSeconds: normalizePositiveInteger(
      options.checkTimeoutSeconds ?? normalized.checkTimeoutSeconds,
      DEFAULT_CHECK_TIMEOUT_SECONDS,
    ),
    sleep: typeof options.sleep === "function" ? options.sleep : sleep,
    now: typeof options.now === "function" ? options.now : Date.now,
  };
  const provider = {
    name: HEXDNS_PROVIDER_NAME,

    async capabilities(request = {}) {
      const zone = normalizeOptionalZone(request.zone ?? request.zone_name);
      const body = await managerRequest(fetchImpl, normalized, {
        method: "GET",
        path: zone ? `/capabilities?zone=${encodeURIComponent(withTrailingDot(zone))}` : "/capabilities",
        operation: "capabilities",
      });
      assertCapabilitiesReady(body, { zone });
      return assertDnsProviderCapabilities({
        provider: HEXDNS_PROVIDER_NAME,
        scopes: [
          "dns01",
          ...(body.scopes ?? body.data?.scopes ?? body.permissions ?? body.data?.permissions ?? []),
          ...(body.allowedZoneScopes ?? body.data?.allowedZoneScopes ?? body.allowed_zone_scopes ?? body.data?.allowed_zone_scopes ?? []),
        ],
        operations: DNS_PROVIDER_OPERATIONS,
        recordTypes: body.record_types ??
          body.recordTypes ??
          body.data?.record_types ??
          body.data?.recordTypes ??
          (body.allowedRecordType || body.allowed_record_type ? [body.allowedRecordType ?? body.allowed_record_type] : [DNS_TXT_RECORD]),
        ttlRange: body.ttl_range ?? body.ttlRange ?? body.ttl ?? body.data?.ttl_range ?? body.data?.ttlRange ?? body.data?.ttl,
        supportsCleanupStale: body.supports_cleanup_stale ?? body.supportsCleanupStale ?? true,
      });
    },

    async present(request) {
      const normalizedRequest = assertDns01PresentRequest(request);
      const idempotencyKey = normalizedRequest.idempotencyKey ?? createIdempotencyKey("hexdns-dns01-present");
      const body = await managerRequest(fetchImpl, normalized, {
        method: "POST",
        path: "/present",
        operation: "present",
        idempotencyKey,
        sensitiveValues: [normalizedRequest.value],
        body: {
          zone: withTrailingDot(normalizedRequest.zone),
          fqdn: withTrailingDot(request.fqdn ?? normalizedRequest.challengeFqdn.replace(/^_acme-challenge\./, "")),
          challenge_fqdn: withTrailingDot(normalizedRequest.challengeFqdn),
          value: normalizedRequest.value,
          ttl: normalizedRequest.ttl,
          request_id: idempotencyKey,
        },
      });
      const result = mutationResult("present", normalizedRequest, idempotencyKey, body);
      if (!result.agentPublicationPending) {
        return result;
      }
      if (!result.intentId) {
        throw new HexDnsDns01Error({
          code: "hexdns_dns01_intent_id_missing",
          message: "HexDNS DNS-01 Agent publication response did not include an intent id",
          operation: "present",
          status: 202,
          retryable: false,
          details: {
            providerStatus: result.providerStatus,
            status: result.status,
            propagationState: result.propagationState,
          },
        });
      }
      const statusResult = await waitForPresentIntentReady(fetchImpl, normalized, retryContext, result.intentId);
      return {
        ...result,
        intentStatus: statusResult.intentStatus,
        providerStatus: statusResult.providerStatus ?? result.providerStatus,
        agentStatus: statusResult.agentStatus,
        propagationState: statusResult.propagationState ?? result.propagationState,
        statusPollAttempts: statusResult.attempts,
        authoritativeObservationPending: statusResult.authoritativeObservationPending,
        authoritativeObserved: statusResult.authoritativeObserved,
      };
    },

    async check(request) {
      const normalizedRequest = assertDns01CheckRequest(request);
      const idempotencyKey = normalizedRequest.idempotencyKey ?? createIdempotencyKey("hexdns-dns01-check");
      const { body, attempts } = await checkUntilPropagated(fetchImpl, normalized, retryContext, normalizedRequest, idempotencyKey, request);
      const payload = body.data ?? body;
      return mutationResult("check", normalizedRequest, idempotencyKey, body, {
        propagated: payload.propagated === true,
        attempts,
      });
    },

    async cleanup(request) {
      const normalizedRequest = assertDns01CleanupRequest(request);
      const idempotencyKey = normalizedRequest.idempotencyKey ?? createIdempotencyKey("hexdns-dns01-cleanup");
      let body;
      try {
        body = await managerRequest(fetchImpl, normalized, {
          method: "POST",
          path: "/cleanup",
          operation: "cleanup",
          idempotencyKey,
          sensitiveValues: [normalizedRequest.value],
          body: {
            zone: withTrailingDot(normalizedRequest.zone),
            challenge_fqdn: withTrailingDot(normalizedRequest.challengeFqdn),
            value: normalizedRequest.value,
            request_id: idempotencyKey,
          },
        });
      } catch (error) {
        if (isCleanupDeliveryPending(error)) {
          return mutationResult("cleanup", normalizedRequest, idempotencyKey, {}, {
            ok: false,
            removed: 0,
            providerStatus: "cleanup_delivery_pending",
            propagationState: "awaiting_agent_cleanup",
            cleanupPending: true,
            cleanupObserved: false,
          });
        }
        throw error;
      }
      const payload = body.data ?? body;
      const result = mutationResult("cleanup", normalizedRequest, idempotencyKey, body, {
        removed: Number(payload.removed ?? payload.removed_count ?? 0),
        providerStatus: payload.providerStatus ?? payload.provider_status ?? null,
        agentStatus: payload.agentStatus ?? payload.agent_status ?? null,
        propagationState: payload.propagationState ?? payload.propagation_state ?? null,
        cleanupPending: (payload.providerStatus ?? payload.provider_status) === "cleanup_intent_recorded",
        cleanupObserved: payload.cleanupObserved === true || (payload.providerStatus ?? payload.provider_status) === "cleanup_observed",
      });
      if (!result.cleanupPending || result.cleanupObserved) {
        return result;
      }
      if (!result.intentId) {
        throw new HexDnsDns01Error({
          code: "hexdns_dns01_cleanup_intent_id_missing",
          message: "HexDNS DNS-01 Agent cleanup response did not include an intent id",
          operation: "cleanup",
          status: 202,
          retryable: false,
          details: {
            providerStatus: result.providerStatus,
            status: result.status,
            propagationState: result.propagationState,
          },
        });
      }
      const statusResult = await waitForCleanupIntentReady(fetchImpl, normalized, retryContext, result.intentId);
      if (statusResult.cleanupObserved === true || statusResult.intentStatus === "cleaned" || statusResult.propagationState === "cleaned") {
        return {
          ...result,
          intentStatus: statusResult.intentStatus,
          providerStatus: statusResult.providerStatus ?? result.providerStatus,
          agentStatus: statusResult.agentStatus,
          propagationState: statusResult.propagationState ?? result.propagationState,
          cleanupObserved: true,
          cleanupPending: false,
          statusPollAttempts: statusResult.attempts,
        };
      }

      const proofIdempotencyKey = `${idempotencyKey}:observe`;
      const proofBody = await managerRequest(fetchImpl, normalized, {
        method: "POST",
        path: "/cleanup",
        operation: "cleanup",
        idempotencyKey: proofIdempotencyKey,
        sensitiveValues: [normalizedRequest.value],
        body: {
          zone: withTrailingDot(normalizedRequest.zone),
          challenge_fqdn: withTrailingDot(normalizedRequest.challengeFqdn),
          value: normalizedRequest.value,
          request_id: proofIdempotencyKey,
        },
      });
      const proofPayload = proofBody.data ?? proofBody;
      return mutationResult("cleanup", normalizedRequest, proofIdempotencyKey, proofBody, {
        removed: Number(proofPayload.removed ?? proofPayload.removed_count ?? 0),
        providerStatus: proofPayload.providerStatus ?? proofPayload.provider_status ?? null,
        agentStatus: proofPayload.agentStatus ?? proofPayload.agent_status ?? statusResult.agentStatus,
        propagationState: proofPayload.propagationState ?? proofPayload.propagation_state ?? statusResult.propagationState,
        cleanupPending: (proofPayload.providerStatus ?? proofPayload.provider_status) === "cleanup_intent_recorded",
        cleanupObserved: proofPayload.cleanupObserved === true || (proofPayload.providerStatus ?? proofPayload.provider_status) === "cleanup_observed",
        intentId: result.intentId,
        intentStatus: statusResult.intentStatus,
        statusPollAttempts: statusResult.attempts,
      });
    },

    async cleanupStale(request) {
      const normalizedRequest = assertDns01CleanupStaleRequest(request);
      const idempotencyKey = request?.idempotencyKey ?? request?.idempotency_key ?? createIdempotencyKey("hexdns-dns01-cleanup-stale");
      const body = await managerRequest(fetchImpl, normalized, {
        method: "POST",
        path: "/cleanup-stale",
        operation: "cleanupStale",
        idempotencyKey,
        body: {
          zone: withTrailingDot(normalizedRequest.zone),
          older_than_seconds: normalizedRequest.olderThanSeconds,
          request_id: idempotencyKey,
        },
      });
      const payload = body.data ?? body;
      return {
        ok: true,
        provider: HEXDNS_PROVIDER_NAME,
        operation: "cleanupStale",
        zone: normalizedRequest.zone,
        removed: Number(payload.cleanedRecords ?? payload.cleaned_records ?? payload.removed ?? payload.removed_count ?? 0),
        requestId: idempotencyKey,
      };
    },

    async status(intentId) {
      const normalizedIntentId = normalizeIntentId(intentId);
      const body = await managerRequest(fetchImpl, normalized, {
        method: "GET",
        path: `/status/${encodeURIComponent(normalizedIntentId)}`,
        operation: "status",
      });
      return body.data ?? body;
    },
  };

  return assertDnsProvider(provider);
}

function assertCapabilitiesReady(body, { zone } = {}) {
  const payload = body.data ?? body;
  const status = payload.status ?? payload.evidence?.status;
  const mutationPath = payload.mutationPath ?? payload.mutation_path;
  const blockingRequirements = [
    ...(Array.isArray(payload.blockingRequirements) ? payload.blockingRequirements : []),
    ...(Array.isArray(payload.blocking_requirements) ? payload.blocking_requirements : []),
    ...(Array.isArray(payload.evidence?.blockingRequirements) ? payload.evidence.blockingRequirements : []),
  ].map((item) => String(item));

  if (status === "zone_change_set_required" || mutationPath === "zone-change-set-required" || blockingRequirements.includes("zone_change_set_mutation_lane")) {
    throw new HexDnsDns01Error({
      code: "hexdns_dns01_zone_change_set_required",
      message: "HexDNS DNS-01 zone is managed by change sets and requires a compatible publication lane",
      operation: "capabilities",
      status: 200,
      retryable: false,
      details: {
        managerCode: "ZONE_CHANGE_SET_REQUIRED",
        externalGate: "hexdns_dns01_change_set_publication_required",
        blockedExternal: true,
        zone,
        mutationPath,
        blockingRequirements,
      },
    });
  }

  if (mutationPath === "fenced-agent-required" || blockingRequirements.includes("agent_zone_record_sets")) {
    throw new HexDnsDns01Error({
      code: "hexdns_dns01_agent_delivery_required",
      message: "HexDNS DNS-01 Agent publication prerequisites are not complete",
      operation: "capabilities",
      status: 200,
      retryable: false,
      details: {
        managerCode: "ACME_DNS01_AGENT_REQUIRED",
        externalGate: "hexdns_agent_dns01_publication",
        blockedExternal: true,
        zone,
        mutationPath,
        blockingRequirements,
      },
    });
  }

  if (status === "configuration_required" || blockingRequirements.includes("authoritative_dns_query_configuration")) {
    throw new HexDnsDns01Error({
      code: "hexdns_dns01_configuration_required",
      message: "HexDNS DNS-01 propagation verification is not fully configured",
      operation: "capabilities",
      status: 200,
      retryable: false,
      details: {
        externalGate: "hexdns_dns01_configuration_required",
        blockedExternal: true,
        zone,
        mutationPath,
        blockingRequirements,
      },
    });
  }
}

function normalizeOptionalZone(value) {
  const text = String(value ?? "").trim().toLowerCase().replace(/\.$/, "");
  return text || null;
}

export function normalizeHexDnsDns01Config(config = {}, options = {}) {
  const source = config.hex_dns ?? config.hexdns ?? config.dns ?? config;
  const managerApiUrl = options.managerApiUrl ?? source.managerApiUrl ?? source.manager_api_url;
  const inlineToken = options.token ?? source.token;
  const tokenFile = options.tokenFile ?? source.tokenFile ?? source.token_file ?? process.env.HEXDNS_SCOPED_TOKEN_FILE;
  if (inlineToken) {
    throw new HexDnsDns01Error({
      code: "hexdns_inline_token_forbidden",
      message: "HexDNS DNS-01 Manager API requires token_file custody, not an inline token",
      operation: "configure",
      details: {
        rawTokenAccepted: false,
        tokenFileRequired: true,
      },
    });
  }
  if (!tokenFile) {
    throw new HexDnsDns01Error({
      code: "hexdns_token_file_required",
      message: "HexDNS DNS-01 scoped token file is required",
      operation: "configure",
    });
  }
  const token = readSecretFile(tokenFile, "scoped_token");
  const authScheme = options.authScheme ?? source.authScheme ?? source.auth_scheme ?? "Bearer";
  const ca = readPublicMaterialFile(
    options.caFile ??
      source.caFile ??
      source.ca_file ??
      source.trustBundleFile ??
      source.trust_bundle_file ??
      process.env.HEXDNS_MANAGER_CA_FILE ??
      process.env.HEXDNS_MANAGER_TRUST_BUNDLE_FILE,
    "manager_ca",
  );
  const clientCert = readPublicMaterialFile(
    options.clientCertFile ??
      source.clientCertFile ??
      source.client_cert_file ??
      process.env.HEXDNS_MANAGER_CLIENT_CERT_FILE,
    "manager_client_certificate",
  );
  const clientKey = readSecretFile(
    options.clientKeyFile ??
      source.clientKeyFile ??
      source.client_key_file ??
      process.env.HEXDNS_MANAGER_CLIENT_KEY_FILE,
    "manager_client_key",
  );

  if (!managerApiUrl) {
    throw new HexDnsDns01Error({
      code: "hexdns_manager_url_required",
      message: "HexDNS DNS-01 Manager API URL is required",
      operation: "configure",
    });
  }
  const parsed = new URL(managerApiUrl);
  if (parsed.username || parsed.password) {
    throw new HexDnsDns01Error({
      code: "hexdns_manager_url_credentials_forbidden",
      message: "HexDNS DNS-01 Manager API URL must not include credentials",
      operation: "configure",
    });
  }
  if (parsed.search || parsed.hash) {
    throw new HexDnsDns01Error({
      code: "hexdns_manager_url_query_fragment_forbidden",
      message: "HexDNS DNS-01 Manager API URL must not include query or fragment",
      operation: "configure",
    });
  }
  if (parsed.protocol !== "https:" && options.allowHttp !== true) {
    throw new HexDnsDns01Error({
      code: "hexdns_https_required",
      message: "HexDNS DNS-01 Manager API requires HTTPS unless an explicit lab fixture allows HTTP",
      operation: "configure",
      details: { managerApiUrl },
    });
  }
  if (!token) {
    throw new HexDnsDns01Error({
      code: "hexdns_token_required",
      message: "HexDNS DNS-01 scoped token is required",
      operation: "configure",
    });
  }
  if ((clientCert && !clientKey) || (!clientCert && clientKey)) {
    throw new HexDnsDns01Error({
      code: "hexdns_mtls_config_incomplete",
      message: "HexDNS DNS-01 Manager API mTLS requires both client certificate and client key files",
      operation: "configure",
      details: {
        clientCertificateConfigured: Boolean(clientCert),
        clientKeyConfigured: Boolean(clientKey),
      },
    });
  }
  return {
    managerApiUrl: parsed.toString().replace(/\/$/, ""),
    token,
    authScheme,
    ca,
    clientCert,
    clientKey,
    requestTimeoutMs: normalizeRequestTimeoutMs(
      options.requestTimeoutMs ??
        source.requestTimeoutMs ??
        source.request_timeout_ms ??
        process.env.HEXSHIELD_HEXDNS_DNS01_REQUEST_TIMEOUT_MS ??
        process.env.HEXSHIELD_HEXDNS_MANAGER_REQUEST_TIMEOUT_MS,
    ),
    checkRetryDelayMs: normalizePositiveInteger(
      options.checkRetryDelayMs ??
        source.checkRetryDelayMs ??
        source.check_retry_delay_ms ??
        process.env.HEXSHIELD_HEXDNS_DNS01_CHECK_RETRY_DELAY_MS,
      DEFAULT_CHECK_RETRY_DELAY_MS,
    ),
    checkMaxAttempts: normalizeOptionalPositiveInteger(
      options.checkMaxAttempts ??
        source.checkMaxAttempts ??
        source.check_max_attempts ??
        process.env.HEXSHIELD_HEXDNS_DNS01_CHECK_MAX_ATTEMPTS,
    ),
    checkTimeoutSeconds: normalizePositiveInteger(
      options.checkTimeoutSeconds ??
        source.checkTimeoutSeconds ??
        source.check_timeout_seconds ??
        process.env.HEXSHIELD_HEXDNS_DNS01_CHECK_TIMEOUT_SECONDS,
      DEFAULT_CHECK_TIMEOUT_SECONDS,
    ),
    redaction: { knownSensitiveValues: [token, ca, clientCert, clientKey].filter(Boolean) },
  };
}

function normalizePositiveInteger(value, fallback) {
  const candidate = value ?? fallback;
  const number = Number(candidate);
  if (!Number.isInteger(number) || number <= 0) {
    return fallback;
  }
  return number;
}

function normalizeOptionalPositiveInteger(value) {
  if (value === undefined || value === null || value === "") {
    return undefined;
  }
  const number = Number(value);
  return Number.isInteger(number) && number > 0 ? number : undefined;
}

function normalizeRequestTimeoutMs(value) {
  const number = Number(value ?? DEFAULT_MANAGER_REQUEST_TIMEOUT_MS);
  if (!Number.isInteger(number) || number < 100 || number > 300_000) {
    throw new HexDnsDns01Error({
      code: "hexdns_request_timeout_invalid",
      message: "HexDNS DNS-01 Manager API request timeout must be between 100 and 300000 milliseconds",
      operation: "configure",
      details: { min_ms: 100, max_ms: 300000 },
    });
  }
  return number;
}

function readSecretFile(path, kind) {
  return readManagedFile(path, { kind, protectedMaterial: true });
}

function readPublicMaterialFile(path, kind) {
  return readManagedFile(path, { kind, protectedMaterial: false });
}

function readManagedFile(path, { kind, protectedMaterial }) {
  if (!path) {
    return undefined;
  }
  const filePath = String(path);
  if (!isAbsolute(filePath)) {
    throw materialFileError({
      code: "hexdns_material_file_path_invalid",
      message: "HexDNS DNS-01 material files must use absolute paths",
      kind,
      protectedMaterial,
    });
  }

  let linkStatus;
  try {
    linkStatus = lstatSync(filePath);
  } catch {
    throw materialFileError({
      code: "hexdns_material_file_read_failed",
      message: "HexDNS DNS-01 material file could not be inspected",
      kind,
      protectedMaterial,
    });
  }

  if (linkStatus.isSymbolicLink()) {
    throw materialFileError({
      code: "hexdns_material_file_symlink_forbidden",
      message: "HexDNS DNS-01 material files must not be symbolic links",
      kind,
      protectedMaterial,
    });
  }

  let resolvedPath;
  let fileStatus;
  try {
    resolvedPath = realpathSync(filePath);
    fileStatus = statSync(resolvedPath);
  } catch {
    throw materialFileError({
      code: "hexdns_material_file_read_failed",
      message: "HexDNS DNS-01 material file could not be resolved",
      kind,
      protectedMaterial,
    });
  }

  if (!fileStatus.isFile()) {
    throw materialFileError({
      code: "hexdns_material_file_not_regular",
      message: "HexDNS DNS-01 material path must be a regular file",
      kind,
      protectedMaterial,
    });
  }

  if (protectedMaterial && process.platform !== "win32" && (fileStatus.mode & 0o077) !== 0) {
    throw materialFileError({
      code: "hexdns_material_file_permissions_too_broad",
      message: "HexDNS DNS-01 secret material files must be readable only by the owner",
      kind,
      protectedMaterial,
      details: { mode: modeString(fileStatus.mode) },
    });
  }

  if (protectedMaterial && typeof process.getuid === "function" && fileStatus.uid !== process.getuid()) {
    throw materialFileError({
      code: "hexdns_material_file_owner_invalid",
      message: "HexDNS DNS-01 secret material files must be owned by the current user",
      kind,
      protectedMaterial,
    });
  }

  try {
    return readFileSync(resolvedPath, "utf8").trim();
  } catch {
    throw materialFileError({
      code: "hexdns_material_file_read_failed",
      message: "HexDNS DNS-01 material file could not be read",
      kind,
      protectedMaterial,
    });
  }
}

function normalizeIntentId(value) {
  const text = String(value ?? "").trim();
  if (!text || text.includes("/") || text.includes("\\") || text.includes(",") || /[\u0000-\u001f\u007f]/.test(text)) {
    throw new HexDnsDns01Error({
      code: "hexdns_dns01_intent_id_invalid",
      message: "HexDNS DNS-01 intent id is invalid",
      operation: "status",
    });
  }
  return text;
}

function materialFileError({ code, message, kind, protectedMaterial, details = {} }) {
  return new HexDnsDns01Error({
    code,
    message,
    operation: "configure",
    details: {
      kind,
      protectedMaterial,
      ...details,
    },
  });
}

function modeString(mode) {
  return `0${(mode & 0o777).toString(8)}`;
}

function createManagerFetch(config) {
  return async ({ method, path, headers = {}, body }) => {
    const base = new URL(config.managerApiUrl);
    const url = new URL(`${HEXDNS_DNS01_BASE_PATH}${path}`, base);
    const transport = url.protocol === "https:" ? https : http;
    const payload = body ? Buffer.from(JSON.stringify(body)) : undefined;
    return new Promise((resolve, reject) => {
      const req = transport.request({
        method,
        hostname: url.hostname,
        port: url.port || (url.protocol === "https:" ? 443 : 80),
        path: `${url.pathname}${url.search}`,
        headers: {
          "content-type": "application/json",
          "content-length": payload?.length ?? 0,
          authorization: `${config.authScheme} ${config.token}`,
          ...headers,
        },
        ...(url.protocol === "https:" ? {
          rejectUnauthorized: true,
          ...(isIP(url.hostname) ? {} : { servername: url.hostname }),
          minVersion: "TLSv1.3",
          ...(config.ca ? { ca: config.ca } : {}),
          ...(config.clientCert ? { cert: config.clientCert } : {}),
          ...(config.clientKey ? { key: config.clientKey } : {}),
        } : {}),
      }, async (res) => {
        const chunks = [];
        for await (const chunk of res) {
          chunks.push(chunk);
        }
        const text = Buffer.concat(chunks).toString("utf8");
        const responseBody = text ? JSON.parse(text) : {};
        resolve({ statusCode: res.statusCode, body: responseBody });
      });
      req.setTimeout(config.requestTimeoutMs, () => {
        req.destroy(new Error("HexDNS DNS-01 Manager API request timed out"));
      });
      req.on("error", reject);
      if (payload) {
        req.write(payload);
      }
      req.end();
    });
  };
}

async function managerRequest(fetchImpl, config, request) {
  const knownSensitiveValues = [
    ...(config.redaction?.knownSensitiveValues ?? []),
    ...(request.sensitiveValues ?? []),
  ].filter(Boolean);
  let response;
  try {
    response = await fetchImpl({
      method: request.method,
      path: request.path,
      headers: {
        authorization: `${config.authScheme} ${config.token}`,
        ...(request.idempotencyKey ? { "idempotency-key": request.idempotencyKey } : {}),
      },
      body: request.body,
    });
  } catch (error) {
    throw new HexDnsDns01Error({
      code: "hexdns_manager_request_failed",
      message: "HexDNS DNS-01 Manager API request failed",
      operation: request.operation,
      retryable: true,
      details: { error: redactSensitive(error.message, { knownSensitiveValues }) },
      redaction: { knownSensitiveValues },
    });
  }
  if (response.statusCode < 200 || response.statusCode >= 300) {
    const managerCode = managerErrorCode(response.body);
    const externalGate = externalGateForManagerCode(managerCode);
    throw new HexDnsDns01Error({
      code: errorCodeForStatus(response.statusCode, managerCode),
      message: "HexDNS DNS-01 Manager API request failed",
      operation: request.operation,
      status: response.statusCode,
      retryable: response.statusCode >= 500,
      details: redactObject({
        managerCode,
        externalGate,
        blockedExternal: Boolean(externalGate),
        body: response.body,
      }, { knownSensitiveValues }),
    });
  }
  return redactObject(response.body, { knownSensitiveValues });
}

async function checkUntilPropagated(fetchImpl, config, retryContext, request, idempotencyKey, originalRequest = {}) {
  const expectedValue = request.expectedValue;
  const timeoutSeconds = normalizePositiveInteger(
    originalRequest.timeoutSeconds ?? originalRequest.timeout_seconds,
    retryContext.checkTimeoutSeconds,
  );
  const startedAt = retryContext.now();
  const deadline = startedAt + timeoutSeconds * 1000;
  let attempts = 0;
  let lastBody = {};

  while (true) {
    attempts += 1;
    const now = retryContext.now();
    const remainingSeconds = Math.max(1, Math.ceil((deadline - now) / 1000));
    const body = await managerRequest(fetchImpl, config, {
      method: "POST",
      path: "/check",
      operation: "check",
      idempotencyKey,
      sensitiveValues: [expectedValue],
      body: {
        zone: withTrailingDot(request.zone),
        challenge_fqdn: withTrailingDot(request.challengeFqdn),
        expected_value: expectedValue,
        timeout_seconds: remainingSeconds,
        request_id: idempotencyKey,
      },
    });
    lastBody = body;
    if ((body.data ?? body).propagated === true) {
      return { body, attempts };
    }

    const reachedMaxAttempts = retryContext.checkMaxAttempts !== undefined && attempts >= retryContext.checkMaxAttempts;
    const reachedDeadline = retryContext.now() >= deadline;
    if (reachedMaxAttempts || reachedDeadline) {
      throw new HexDnsDns01Error({
        code: "hexdns_dns01_not_propagated",
        message: "HexDNS DNS-01 propagation check did not observe the expected TXT record",
        operation: "check",
        status: 200,
        retryable: true,
        details: {
          challengeFqdn: request.challengeFqdn,
          zone: request.zone,
          propagated: false,
          attempts,
          timeoutSeconds,
          response: lastBody,
        },
        redaction: { knownSensitiveValues: [expectedValue] },
      });
    }

    const remainingMs = deadline - retryContext.now();
    const sleepMs = Math.min(retryContext.checkRetryDelayMs, Math.max(0, remainingMs));
    if (sleepMs > 0) {
      await retryContext.sleep(sleepMs);
    }
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForPresentIntentReady(fetchImpl, config, retryContext, intentId) {
  return waitForIntentReady(fetchImpl, config, retryContext, intentId, {
    codePrefix: "hexdns_dns01_intent",
    ready: isPresentIntentReady,
    message: "HexDNS DNS-01 Agent publication intent",
  });
}

async function waitForCleanupIntentReady(fetchImpl, config, retryContext, intentId) {
  return waitForIntentReady(fetchImpl, config, retryContext, intentId, {
    codePrefix: "hexdns_dns01_cleanup_intent",
    ready: isCleanupIntentReady,
    message: "HexDNS DNS-01 Agent cleanup intent",
  });
}

async function waitForIntentReady(fetchImpl, config, retryContext, intentId, { codePrefix, ready, message }) {
  const startedAt = retryContext.now();
  const timeoutSeconds = retryContext.checkTimeoutSeconds;
  const deadline = startedAt + timeoutSeconds * 1000;
  let attempts = 0;
  let lastStatus = {};

  while (true) {
    attempts += 1;
    const body = await managerRequest(fetchImpl, config, {
      method: "GET",
      path: `/status/${encodeURIComponent(intentId)}`,
      operation: "status",
    });
    const status = normalizeIntentStatus(body);
    lastStatus = status;
    if (ready(status)) {
      return {
        ...status,
        attempts,
      };
    }
    if (isTerminalIntentFailure(status)) {
      throw new HexDnsDns01Error({
        code: `${codePrefix}_failed`,
        message: `${message} reached a terminal failure state`,
        operation: "status",
        status: 200,
        retryable: false,
        details: {
          intentId,
          attempts,
          intentStatus: status.intentStatus,
          providerStatus: status.providerStatus,
          agentStatus: status.agentStatus,
          propagationState: status.propagationState,
          failureCode: status.failureCode,
          failureReason: status.failureReason,
        },
      });
    }

    const reachedMaxAttempts = retryContext.checkMaxAttempts !== undefined && attempts >= retryContext.checkMaxAttempts;
    const reachedDeadline = retryContext.now() >= deadline;
    if (reachedMaxAttempts || reachedDeadline) {
      throw new HexDnsDns01Error({
        code: `${codePrefix}_not_ready`,
        message: `${message} was not ready before the polling deadline`,
        operation: "status",
        status: 200,
        retryable: true,
        details: {
          intentId,
          attempts,
          timeoutSeconds,
          status: lastStatus,
        },
      });
    }

    const remainingMs = deadline - retryContext.now();
    const sleepMs = Math.min(retryContext.checkRetryDelayMs, Math.max(0, remainingMs));
    if (sleepMs > 0) {
      await retryContext.sleep(sleepMs);
    }
  }
}

function normalizeIntentStatus(body) {
  const payload = body.data ?? body;
  return redactObject({
    intentId: payload.intentId ?? payload.intent_id,
    intentStatus: payload.intentStatus ?? payload.intent_status ?? payload.status,
    providerStatus: payload.providerStatus ?? payload.provider_status,
    agentStatus: payload.agentStatus ?? payload.agent_status,
    propagationState: payload.propagationState ?? payload.propagation_state,
    authoritativeObservationPending: payload.authoritativeObservationPending ?? payload.authoritative_observation_pending,
    authoritativeObserved: payload.authoritativeObserved ?? payload.authoritative_observed,
    cleanupObservationPending: payload.cleanupObservationPending ?? payload.cleanup_observation_pending,
    cleanupObserved: payload.cleanupObserved ?? payload.cleanup_observed,
    failureCode: payload.failureCode ?? payload.failure_code,
    failureReason: payload.failureReason ?? payload.failure_reason,
    retryable: payload.retryable,
  });
}

function isPresentIntentReady(status) {
  return status.intentStatus === "observation_pending" ||
    status.intentStatus === "observed" ||
    status.providerStatus === "authoritative_observed" ||
    status.propagationState === "awaiting_authoritative_observation" ||
    status.propagationState === "observed" ||
    status.authoritativeObservationPending === true ||
    status.authoritativeObserved === true;
}

function isCleanupIntentReady(status) {
  return status.intentStatus === "cleanup_delivered" ||
    status.intentStatus === "cleaned" ||
    status.providerStatus === "cleanup_agent_applied" ||
    status.providerStatus === "cleanup_observed" ||
    status.propagationState === "awaiting_cleanup_observation" ||
    status.propagationState === "cleaned" ||
    status.cleanupObservationPending === true ||
    status.cleanupObserved === true;
}

function isTerminalIntentFailure(status) {
  return status.intentStatus === "failed" ||
    status.intentStatus === "expired" ||
    status.intentStatus === "ambiguous" ||
    status.providerStatus === "failed" ||
    status.providerStatus === "expired" ||
    status.providerStatus === "ambiguous" ||
    status.propagationState === "failed" ||
    status.propagationState === "expired" ||
    status.retryable === false;
}

function managerErrorCode(body) {
  const payload = body?.data ?? body;
  if (typeof payload?.code === "string") {
    return payload.code;
  }
  if (typeof payload?.error?.code === "string") {
    return payload.error.code;
  }
  if (typeof payload?.error === "string") {
    return payload.error;
  }
  if (Array.isArray(payload?.errors)) {
    const first = payload.errors.find((item) => typeof item?.code === "string");
    if (first) {
      return first.code;
    }
  }
  return undefined;
}

function errorCodeForStatus(status, managerCode) {
  if (managerCode === "ACME_DNS01_AGENT_REQUIRED") {
    return "hexdns_dns01_agent_delivery_required";
  }
  if (managerCode === "ZONE_CHANGE_SET_REQUIRED") {
    return "hexdns_dns01_zone_change_set_required";
  }
  if (status === 401) {
    return "hexdns_unauthorized";
  }
  if (status === 403) {
    return "hexdns_forbidden";
  }
  if (status === 404) {
    return "hexdns_not_found";
  }
  if (status === 409) {
    return "hexdns_conflict";
  }
  return "hexdns_manager_request_failed";
}

function externalGateForManagerCode(managerCode) {
  if (managerCode === "ACME_DNS01_AGENT_REQUIRED") {
    return "hexdns_agent_dns01_publication";
  }
  if (managerCode === "ZONE_CHANGE_SET_REQUIRED") {
    return "hexdns_dns01_change_set_publication_required";
  }
  return undefined;
}

function isCleanupDeliveryPending(error) {
  if (!(error instanceof HexDnsDns01Error) || error.status !== 409) {
    return false;
  }
  const errors = error.details?.body?.errors;
  return Array.isArray(errors) && errors.some((item) => item?.code === "ACME_DNS01_INTENT_NOT_CLEANUP_DELIVERED");
}

function mutationResult(operation, request, idempotencyKey, body, extra = {}) {
  const payload = body.data ?? body;
  const providerStatus = payload.providerStatus ?? payload.provider_status ?? null;
  const propagationState = payload.propagationState ?? payload.propagation_state ?? null;
  const publicationState = payload.publicationState ?? payload.publication_state ?? null;
  const agentPublicationPending = providerStatus === "intent_recorded" ||
    payload.status === "awaiting_agent_publication" ||
    publicationState === "awaiting_agent_publication" ||
    propagationState === "awaiting_agent_publication";
  return redactObject({
    ok: true,
    provider: HEXDNS_PROVIDER_NAME,
    operation,
    challengeFqdn: request.challengeFqdn,
    zone: request.zone,
    recordType: DNS_TXT_RECORD,
    ttl: request.ttl,
    hasTxtValue: true,
    hasIdempotencyKey: Boolean(idempotencyKey),
    requestId: payload.request_id ?? payload.requestId ?? idempotencyKey,
    status: payload.status ?? body.status ?? "ok",
    intentId: payload.intentId ?? payload.intent_id ?? null,
    intentStatus: payload.intentStatus ?? payload.intent_status ?? null,
    providerStatus,
    agentStatus: payload.agentStatus ?? payload.agent_status ?? null,
    publicationState,
    propagationState,
    agentPublicationPending,
    containsLiveHexDnsEvidence: false,
    ...extra,
  });
}

function withTrailingDot(value) {
  const text = String(value ?? "");
  return text.endsWith(".") ? text : `${text}.`;
}
