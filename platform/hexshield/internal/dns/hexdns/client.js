import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";

import {
  assertDns01CheckRequest,
  assertDns01CleanupRequest,
  assertDns01CleanupStaleRequest,
  assertDns01PresentRequest,
  assertDnsProvider,
  assertDnsProviderCapabilities,
  describeDns01Request,
  DnsProviderError,
  DNS_PROVIDER_OPERATIONS,
  DNS_TXT_RECORD,
} from "../provider.js";
import { redactObject, redactSensitive } from "../../logging/redaction.js";
import {
  createIdempotencyKey,
  loadMtlsMaterial,
  loadTokenFile,
  validateTransportConfig,
} from "../../transport/transport.js";

export const HEXDNS_PROVIDER_NAME = "hexdns";
export const HEXDNS_BASE_PATH = "/api/v1/integrations/acme-dns01";
export const HEXDNS_MIN_TTL_SECONDS = 30;
export const HEXDNS_MAX_TTL_SECONDS = 300;
export const HEXDNS_MIN_CLEANUP_STALE_SECONDS = 300;
export const HEXDNS_CHECK_RETRY_DELAY_MS = 2000;
export const HEXDNS_MANAGER_REQUEST_TIMEOUT_MS = 30_000;
export const HEXDNS_LAB_HTTP_TRANSPORT_PROFILES = Object.freeze([
  "lab-http",
  "lab-http-nonlocal",
]);
export const HEXDNS_REQUIRED_SCOPES = Object.freeze([
  "dns01",
  "dns01:read",
  "dns01:present",
  "dns01:cleanup",
  "dns01:check",
]);

export class HexDnsAdapterError extends DnsProviderError {
  constructor(options = {}) {
    super({
      provider: HEXDNS_PROVIDER_NAME,
      ...options,
    });
    this.name = "HexDnsAdapterError";
  }
}

export function createHexDnsProvider(config, options = {}) {
  const normalized = normalizeHexDnsConfig(config, options);
  assertHexDnsConfig(normalized);

  const token = resolveToken(normalized, options);
  const redaction = {
    knownSensitiveValues: [token].filter(Boolean),
  };
  const fetchImpl = options.fetchImpl ?? createNodeManagerFetch(normalized, options);
  if (typeof fetchImpl !== "function") {
    throw new HexDnsAdapterError({
      code: "hexdns_fetch_unavailable",
      message: "HexDNS adapter requires a Manager API request implementation",
      details: { managerApiUrl: normalized.managerApiUrl },
    });
  }

  const requestContext = {
    config: normalized,
    fetchImpl,
    token,
    redaction,
    checkRetryDelayMs: positiveIntegerOrDefault(options.checkRetryDelayMs, HEXDNS_CHECK_RETRY_DELAY_MS),
    checkMaxAttempts: positiveIntegerOrUndefined(options.checkMaxAttempts),
    sleep: typeof options.sleep === "function" ? options.sleep : sleep,
    now: typeof options.now === "function" ? options.now : Date.now,
  };

  const provider = {
    name: HEXDNS_PROVIDER_NAME,

    async capabilities() {
      const body = await managerRequest(requestContext, {
        operation: "capabilities",
        method: "GET",
        path: "/capabilities",
      });

      return assertDnsProviderCapabilities(normalizeHexDnsCapabilities(body));
    },

    async present(request) {
      const normalizedRequest = assertHexDnsPresentRequest(normalized, request);
      const requestId = normalizedRequest.idempotencyKey ?? createIdempotencyKey("hexdns-dns01");
      const body = await managerRequest(requestContext, {
        operation: "present",
        method: "POST",
        path: "/present",
        idempotencyKey: requestId,
        knownSensitiveValues: [normalizedRequest.value],
        body: {
          zone: withTrailingDot(normalizedRequest.zone),
          fqdn: withTrailingDot(normalizedRequest.fqdn),
          challenge_fqdn: withTrailingDot(normalizedRequest.challengeFqdn),
          value: normalizedRequest.value,
          ttl: normalizedRequest.ttl,
          request_id: requestId,
        },
      });

      return normalizeMutationResult("present", normalizedRequest, body, requestId);
    },

    async check(request) {
      const normalizedRequest = assertHexDnsCheckRequest(normalized, request);
      const requestId = normalizedRequest.idempotencyKey ?? createIdempotencyKey("hexdns-dns01-check");
      const { body, attempts } = await checkUntilPropagated(requestContext, normalizedRequest, requestId);

      return normalizeMutationResult("check", normalizedRequest, body, requestId, {
        propagated: true,
        attempts,
      });
    },

    async cleanup(request) {
      const normalizedRequest = assertHexDnsCleanupRequest(normalized, request);
      const requestId = normalizedRequest.idempotencyKey ?? createIdempotencyKey("hexdns-dns01");
      let body;
      try {
        body = await managerRequest(requestContext, {
          operation: "cleanup",
          method: "POST",
          path: "/cleanup",
          idempotencyKey: requestId,
          knownSensitiveValues: [normalizedRequest.value],
          body: {
            zone: withTrailingDot(normalizedRequest.zone),
            challenge_fqdn: withTrailingDot(normalizedRequest.challengeFqdn),
            value: normalizedRequest.value,
            request_id: requestId,
          },
        });
      } catch (error) {
        if (isCleanupDeliveryPending(error)) {
          return normalizeMutationResult("cleanup", normalizedRequest, {}, requestId, {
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
      const payload = managerPayload(body);

      return normalizeMutationResult("cleanup", normalizedRequest, body, requestId, {
        removed: Number(payload?.removed ?? payload?.removed_count ?? 0),
        agentStatus: payload.agentStatus ?? payload.agent_status ?? null,
        propagationState: payload.propagationState ?? payload.propagation_state ?? null,
        cleanupPending: (payload.providerStatus ?? payload.provider_status) === "cleanup_intent_recorded",
        cleanupObserved: payload.cleanupObserved === true || (payload.providerStatus ?? payload.provider_status) === "cleanup_observed",
      });
    },

    async cleanupStale(request) {
      const normalizedRequest = assertHexDnsCleanupStaleRequest(normalized, request);
      const requestId = request?.idempotencyKey ?? request?.idempotency_key ?? createIdempotencyKey("hexdns-dns01");
      const body = await managerRequest(requestContext, {
        operation: "cleanupStale",
        method: "POST",
        path: "/cleanup-stale",
        idempotencyKey: requestId,
        body: {
          zone: withTrailingDot(normalizedRequest.zone),
          older_than_seconds: normalizedRequest.olderThanSeconds,
          request_id: requestId,
        },
      });

      return {
        ok: true,
        provider: HEXDNS_PROVIDER_NAME,
        operation: "cleanupStale",
        zone: normalizedRequest.zone,
        removed: Number(managerPayload(body)?.cleanedRecords ?? managerPayload(body)?.cleaned_records ?? managerPayload(body)?.removed ?? managerPayload(body)?.removed_count ?? 0),
        requestId,
      };
    },
  };

  return assertDnsProvider(provider);
}

export function validateHexDnsConfig(config, options = {}) {
  const normalized = normalizeHexDnsConfig(config, options);
  const issues = [];

  if (normalized.provider !== HEXDNS_PROVIDER_NAME) {
    issues.push(issue("dns.provider", "HexDNS adapter requires provider hexdns", "provider_not_hexdns"));
  }

  if (!normalized.managerApiUrl) {
    issues.push(issue("dns.manager_api_url", "HexDNS Manager API URL is required", "manager_api_url_required"));
  } else {
    let managerUrl = null;
    try {
      managerUrl = new URL(normalized.managerApiUrl);
    } catch {
      issues.push(issue("dns.manager_api_url", "HexDNS Manager API URL must be absolute", "manager_api_url_invalid"));
    }
    if (managerUrl?.username || managerUrl?.password) {
      issues.push(issue("dns.manager_api_url", "HexDNS Manager API URL must not include credentials", "manager_api_url_credentials_forbidden"));
    }
    if (managerUrl?.search || managerUrl?.hash) {
      issues.push(issue("dns.manager_api_url", "HexDNS Manager API URL must not include query or fragment", "manager_api_url_query_fragment_forbidden"));
    }
  }

  if (normalized.environment === "prod" || normalized.environment === "production") {
    if (normalized.auth.token) {
      issues.push(issue("dns.auth.token", "HexDNS production config must use token_file custody, not an inline token", "inline_token_forbidden"));
    }
    if (!normalized.auth.tokenFile) {
      issues.push(issue("dns.auth.token_file", "HexDNS production config requires a token file", "token_file_required"));
    }
  } else if (!normalized.auth.token && !normalized.auth.tokenFile) {
    issues.push(issue("dns.auth.token_file", "HexDNS service account token file is required", "token_file_required"));
  }

  if (!Array.isArray(normalized.zones) || normalized.zones.length === 0) {
    issues.push(issue("dns.zones", "at least one HexDNS zone scope is required", "zones_required"));
  }

  if (isHexDnsLabHttpTransportProfile(normalized.transport.requestedProfile) && normalized.environment !== "lab") {
    issues.push(
      issue(
        "dns.transport_profile",
        "HexDNS lab HTTP transport profiles are allowed only in environment lab",
        "lab_http_transport_profile_lab_only",
      ),
    );
  }

  if (!Number.isInteger(normalized.ttlSeconds) ||
      normalized.ttlSeconds < HEXDNS_MIN_TTL_SECONDS ||
      normalized.ttlSeconds > HEXDNS_MAX_TTL_SECONDS) {
    issues.push(
      issue(
        "dns.acme_dns01.ttl_seconds",
        `HexDNS DNS-01 TTL must be ${HEXDNS_MIN_TTL_SECONDS}-${HEXDNS_MAX_TTL_SECONDS} seconds`,
        "ttl_invalid",
      ),
    );
  }

  if (!Number.isInteger(normalized.propagationTimeoutSeconds) || normalized.propagationTimeoutSeconds <= 0) {
    issues.push(
      issue(
        "dns.acme_dns01.propagation_timeout_seconds",
        "HexDNS propagation timeout must be a positive integer",
        "propagation_timeout_invalid",
      ),
    );
  }

  if (!Number.isInteger(normalized.cleanupStaleOlderThanSeconds) ||
      normalized.cleanupStaleOlderThanSeconds < HEXDNS_MIN_CLEANUP_STALE_SECONDS) {
    issues.push(
      issue(
        "dns.acme_dns01.cleanup_stale_older_than_seconds",
        `HexDNS cleanup-stale threshold must be at least ${HEXDNS_MIN_CLEANUP_STALE_SECONDS} seconds`,
        "cleanup_stale_threshold_invalid",
      ),
    );
  }

  if (!Number.isInteger(normalized.requestTimeoutMs) ||
      normalized.requestTimeoutMs < 100 ||
      normalized.requestTimeoutMs > 300_000) {
    issues.push(
      issue(
        "dns.request_timeout_ms",
        "HexDNS Manager API request timeout must be between 100 and 300000 milliseconds",
        "request_timeout_invalid",
      ),
    );
  }

  const transportValidation = validateTransportConfig(createHexDnsTransportConfig(normalized));
  if (!transportValidation.valid) {
    for (const transportIssue of transportValidation.issues) {
      issues.push(issue(`transport.${transportIssue.path}`, transportIssue.message, transportIssue.code));
    }
  }

  return {
    valid: issues.length === 0,
    issues,
    config: issues.length === 0 ? normalized : null,
  };
}

export function assertHexDnsConfig(config, options = {}) {
  const validation = validateHexDnsConfig(config, options);
  if (!validation.valid) {
    throw new HexDnsAdapterError({
      code: "hexdns_config_invalid",
      message: "HexDNS adapter configuration is invalid",
      details: { issues: validation.issues },
      redaction: { knownSensitiveValues: [validation.config?.auth?.token].filter(Boolean) },
    });
  }

  return validation.config;
}

export function normalizeHexDnsConfig(input = {}, options = {}) {
  const root = input.hex_shield ?? input;
  const source = root.hexdns ?? root.dns ?? root;
  const acme = source.acme_dns01 ?? {};
  const auth = source.auth ?? {};
  const transport = source.transport ?? root.transport ?? {};
  const standaloneTls = source.tls ?? {};
  const standaloneMtls = standaloneTls.mtls ?? {};
  const transportMtls = transport.mtls ?? {};
  const mtls = root.mtls ?? transportMtls ?? {};
  const zones = normalizeZones(source.zones ?? options.zones ?? []);
  const environment = options.environment ?? root.environment ?? source.environment ?? "prod";
  const managerApiUrl = options.managerApiUrl ?? source.managerApiUrl ?? source.manager_api_url;
  const mtlsEnabled = Boolean(
    options.mtls?.enabled ??
      mtls.enabled ??
      standaloneMtls.enabled ??
      transportMtls.enabled ??
      false,
  );
  const requestedTransportProfile = options.transportProfile ??
    source.transportProfile ??
    source.transport_profile ??
    transport.profile ??
    (mtlsEnabled ? "mtls-service" : "tls-server");

  return {
    provider: source.provider ?? HEXDNS_PROVIDER_NAME,
    environment,
    managerApiUrl,
    auth: {
      type: options.authType ?? auth.type ?? "service_account_token",
      token: auth.token,
      tokenFile: options.tokenFile ?? auth.tokenFile ?? auth.token_file,
      scheme: options.authScheme ?? auth.scheme ?? "Bearer",
    },
    zones,
    ttlSeconds: numberOrDefault(
      options.ttlSeconds ?? source.ttlSeconds ?? source.ttl_seconds ?? acme.ttlSeconds ?? acme.ttl_seconds,
      60,
    ),
    propagationTimeoutSeconds: numberOrDefault(
      options.propagationTimeoutSeconds ??
        source.propagationTimeoutSeconds ??
        source.propagation_timeout_seconds ??
        acme.propagationTimeoutSeconds ??
        acme.propagation_timeout_seconds,
      120,
    ),
    cleanupStaleOlderThanSeconds: numberOrDefault(
      options.cleanupStaleOlderThanSeconds ??
        source.cleanupStaleOlderThanSeconds ??
        source.cleanup_stale_older_than_seconds ??
        acme.cleanupStaleOlderThanSeconds ??
        acme.cleanup_stale_older_than_seconds,
      3600,
    ),
    requestTimeoutMs: integerConfigOrDefault(
      options.requestTimeoutMs ??
        source.requestTimeoutMs ??
        source.request_timeout_ms ??
        acme.requestTimeoutMs ??
        acme.request_timeout_ms ??
        process.env.HEXSHIELD_HEXDNS_DNS01_REQUEST_TIMEOUT_MS ??
        process.env.HEXSHIELD_HEXDNS_MANAGER_REQUEST_TIMEOUT_MS,
      HEXDNS_MANAGER_REQUEST_TIMEOUT_MS,
    ),
    transport: {
      requestedProfile: requestedTransportProfile,
      profile: normalizeHexDnsTransportProfile(requestedTransportProfile, environment),
      minVersion: root.tls_policy?.min_version ?? source.tls_policy?.min_version ?? transport.minVersion ?? "TLS1.3",
      allowTls12Fallback: root.tls_policy?.allow_tls12_fallback ??
        source.tls_policy?.allow_tls12_fallback ??
        transport.allowTls12Fallback ??
        false,
      tls12Exception: root.tls_policy?.tls12_exception ?? source.tls_policy?.tls12_exception ?? transport.tls12Exception,
      verifyServerName: root.tls_policy?.verify_server_name ??
        source.tls_policy?.verify_server_name ??
        transport.verifyServerName ??
        true,
      insecureSkipVerify: root.tls_policy?.insecureSkipVerify ??
        source.tls_policy?.insecureSkipVerify ??
        transport.insecureSkipVerify ??
        false,
      rejectUnauthorized: root.tls_policy?.rejectUnauthorized ??
        source.tls_policy?.rejectUnauthorized ??
        transport.rejectUnauthorized ??
        true,
      caFile: options.caFile ??
        mtls.ca_file ??
        mtls.caFile ??
        root.ca?.trust_bundle_path ??
        standaloneMtls.ca_bundle_file ??
        standaloneMtls.caFile ??
        transport.caFile ??
        transport.ca_file,
      mtls: {
        enabled: mtlsEnabled,
        clientAuth: mtls.client_auth ?? mtls.clientAuth ?? transportMtls.clientAuth ?? (mtlsEnabled ? "required" : "none"),
        certFile: options.certFile ??
          mtls.cert_file ??
          mtls.certFile ??
          standaloneMtls.client_cert_file ??
          standaloneMtls.certFile ??
          transportMtls.certFile ??
          transportMtls.cert_file,
        keyFile: options.keyFile ??
          mtls.key_file ??
          mtls.keyFile ??
          standaloneMtls.client_key_file ??
          standaloneMtls.keyFile ??
          transportMtls.keyFile ??
          transportMtls.key_file,
        caFile: options.caFile ??
          mtls.ca_file ??
          mtls.caFile ??
          root.ca?.trust_bundle_path ??
          standaloneMtls.ca_bundle_file ??
          standaloneMtls.caFile ??
          transportMtls.caFile ??
          transportMtls.ca_file ??
          transport.caFile ??
          transport.ca_file,
      },
    },
  };
}

function normalizeHexDnsTransportProfile(profile, environment) {
  if (isHexDnsLabHttpTransportProfile(profile) && environment === "lab") {
    return "dev-local";
  }

  return profile;
}

function isHexDnsLabHttpTransportProfile(profile) {
  return HEXDNS_LAB_HTTP_TRANSPORT_PROFILES.includes(profile);
}

export function createHexDnsTransportConfig(config) {
  return {
    environment: config.environment,
    profile: config.transport.profile,
    endpointUrl: config.managerApiUrl,
    tls: {
      minVersion: config.transport.minVersion,
      allowTls12Fallback: config.transport.allowTls12Fallback,
      tls12Exception: config.transport.tls12Exception,
      verifyServerName: config.transport.verifyServerName,
      insecureSkipVerify: config.transport.insecureSkipVerify,
      rejectUnauthorized: config.transport.rejectUnauthorized,
      caFile: config.transport.caFile,
    },
    mtls: config.transport.mtls,
    auth: {
      tokenFile: config.auth.tokenFile,
      scheme: config.auth.scheme,
    },
  };
}

function assertHexDnsPresentRequest(config, request) {
  const normalized = assertDns01PresentRequest({
    ...request,
    ttl: request.ttl ?? config.ttlSeconds,
  });
  return validateHexDnsValueRequest(config, request, normalized, "present");
}

function assertHexDnsCheckRequest(config, request) {
  const normalized = assertDns01CheckRequest(request);
  return validateHexDnsValueRequest(config, request, {
    ...normalized,
    timeoutSeconds: request.timeoutSeconds ?? request.timeout_seconds ?? config.propagationTimeoutSeconds,
  }, "check");
}

function assertHexDnsCleanupRequest(config, request) {
  return validateHexDnsValueRequest(config, request, assertDns01CleanupRequest(request), "cleanup");
}

function assertHexDnsCleanupStaleRequest(config, request) {
  const normalized = assertDns01CleanupStaleRequest({
    ...request,
    olderThanSeconds: request.olderThanSeconds ?? request.older_than_seconds ?? config.cleanupStaleOlderThanSeconds,
  });
  if (normalized.olderThanSeconds < HEXDNS_MIN_CLEANUP_STALE_SECONDS) {
    throw new HexDnsAdapterError({
      code: "hexdns_cleanup_stale_threshold_invalid",
      message: "HexDNS cleanup-stale threshold is below the contract minimum",
      operation: "cleanupStale",
      details: {
        zone: normalized.zone,
        olderThanSeconds: normalized.olderThanSeconds,
        minimumSeconds: HEXDNS_MIN_CLEANUP_STALE_SECONDS,
      },
    });
  }

  assertAllowedZone(config, normalized.zone, "cleanupStale");
  return normalized;
}

function validateHexDnsValueRequest(config, originalRequest, normalized, operation) {
  if (normalized.ttl !== undefined &&
      (normalized.ttl < HEXDNS_MIN_TTL_SECONDS || normalized.ttl > HEXDNS_MAX_TTL_SECONDS)) {
    throw new HexDnsAdapterError({
      code: "hexdns_ttl_invalid",
      message: "HexDNS DNS-01 TTL is outside the contract range",
      operation,
      details: {
        request: describeDns01Request(originalRequest),
        minTtlSeconds: HEXDNS_MIN_TTL_SECONDS,
        maxTtlSeconds: HEXDNS_MAX_TTL_SECONDS,
      },
      redaction: requestRedaction(originalRequest),
    });
  }

  const zone = normalized.zone ?? inferAllowedZone(config, normalized.challengeFqdn, operation);
  assertAllowedZone(config, zone, operation);
  if (!challengeUnderZone(normalized.challengeFqdn, zone)) {
    throw new HexDnsAdapterError({
      code: "hexdns_challenge_outside_zone",
      message: "DNS-01 challenge FQDN is outside the configured HexDNS zone scope",
      operation,
      details: {
        request: describeDns01Request(originalRequest),
        zone,
      },
      redaction: requestRedaction(originalRequest),
    });
  }

  return {
    ...normalized,
    zone,
    fqdn: normalizeDnsName(originalRequest.fqdn ?? normalized.challengeFqdn.replace(/^_acme-challenge\./, "")),
  };
}

async function managerRequest(context, request) {
  const url = buildManagerUrl(context.config.managerApiUrl, request.path);
  const knownSensitiveValues = [
    context.token,
    ...(request.knownSensitiveValues ?? []),
  ].filter(Boolean);
  const headers = {
    accept: "application/json",
    authorization: `${context.config.auth.scheme} ${context.token}`,
  };

  if (request.method !== "GET") {
    headers["content-type"] = "application/json";
  }

  if (request.idempotencyKey) {
    headers["Idempotency-Key"] = request.idempotencyKey;
  }

  let response;
  try {
    response = await context.fetchImpl(url, {
      method: request.method,
      headers,
      body: request.method === "GET" ? undefined : JSON.stringify(request.body),
    });
  } catch (error) {
    throw new HexDnsAdapterError({
      code: "hexdns_request_failed",
      message: "HexDNS Manager API request failed",
      operation: request.operation,
      retryable: true,
      details: {
        url,
        error: redactSensitive(error.message),
      },
      redaction: { knownSensitiveValues },
    });
  }

  const body = await readResponseBody(response);
  if (!response.ok) {
    const managerCode = managerErrorCode(body);
    throw new HexDnsAdapterError({
      code: errorCodeForStatus(response.status, managerCode),
      message: "HexDNS Manager API returned an error",
      operation: request.operation,
      status: response.status,
      retryable: response.status >= 500,
      details: {
        url,
        status: response.status,
        managerCode,
        externalGate: managerCode === "ACME_DNS01_AGENT_REQUIRED"
          ? "hexdns_agent_dns01_publication"
          : undefined,
        blockedExternal: managerCode === "ACME_DNS01_AGENT_REQUIRED" ? true : undefined,
        response: body,
      },
      redaction: { knownSensitiveValues },
    });
  }

  return body ?? {};
}

async function checkUntilPropagated(context, request, requestId) {
  const timeoutSeconds = request.timeoutSeconds;
  const startedAt = context.now();
  const deadline = startedAt + timeoutSeconds * 1000;
  const retryDelayMs = context.checkRetryDelayMs;
  const maxAttempts = context.checkMaxAttempts;
  let attempts = 0;
  let lastBody = {};

  while (true) {
    attempts += 1;
    const now = context.now();
    const remainingSeconds = Math.max(1, Math.ceil((deadline - now) / 1000));
    const body = await managerRequest(context, {
      operation: "check",
      method: "POST",
      path: "/check",
      idempotencyKey: requestId,
      knownSensitiveValues: [request.expectedValue],
      body: {
        zone: withTrailingDot(request.zone),
        challenge_fqdn: withTrailingDot(request.challengeFqdn),
        expected_value: request.expectedValue,
        timeout_seconds: remainingSeconds,
        request_id: requestId,
      },
    });

    lastBody = body;
    if (managerPayload(body).propagated === true) {
      return { body, attempts };
    }

    const reachedMaxAttempts = maxAttempts !== undefined && attempts >= maxAttempts;
    const reachedDeadline = context.now() >= deadline;
    if (reachedMaxAttempts || reachedDeadline) {
      throw new HexDnsAdapterError({
        code: "hexdns_dns01_not_propagated",
        message: "HexDNS DNS-01 propagation check failed",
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
        redaction: { knownSensitiveValues: [request.expectedValue] },
      });
    }

    const remainingMs = deadline - context.now();
    const sleepMs = Math.min(retryDelayMs, Math.max(0, remainingMs));
    if (sleepMs > 0) {
      await context.sleep(sleepMs);
    }
  }
}

async function readResponseBody(response) {
  const contentType = response.headers?.get?.("content-type") ?? "";

  try {
    if (contentType.includes("application/json") && typeof response.json === "function") {
      return await response.json();
    }

    if (typeof response.text === "function") {
      return await response.text();
    }
  } catch (error) {
    return {
      parseError: redactSensitive(error.message),
    };
  }

  return {};
}

function normalizeHexDnsCapabilities(body = {}) {
  const payload = managerPayload(body);
  const operations = normalizeOperationNames(payload.operations ?? payload.supported_operations ?? DNS_PROVIDER_OPERATIONS);
  const scopes = [
    ...HEXDNS_REQUIRED_SCOPES,
    ...(payload.scopes ?? payload.required_scopes ?? payload.permissions ?? []),
    ...(payload.allowedZoneScopes ?? payload.allowed_zone_scopes ?? []),
  ];

  return {
    provider: payload.provider ?? HEXDNS_PROVIDER_NAME,
    scopes,
    operations,
    recordTypes: payload.recordTypes ??
      payload.record_types ??
      (payload.allowedRecordType || payload.allowed_record_type ? [payload.allowedRecordType ?? payload.allowed_record_type] : [DNS_TXT_RECORD]),
    ttlRange: payload.ttlRange ?? payload.ttl_range ?? payload.ttl ?? {
      min: HEXDNS_MIN_TTL_SECONDS,
      max: HEXDNS_MAX_TTL_SECONDS,
      default: 60,
    },
    supportsCleanupStale: payload.supportsCleanupStale ?? payload.supports_cleanup_stale ?? operations.includes("cleanupStale"),
  };
}

function normalizeOperationNames(operations) {
  return operations.map((operation) => operation === "cleanup-stale" ? "cleanupStale" : operation);
}

function normalizeMutationResult(operation, request, body = {}, requestId, extra = {}) {
  const payload = managerPayload(body);
  const providerStatus = payload.providerStatus ?? payload.provider_status;
  const agentPublicationPending = providerStatus === "intent_recorded" ||
    payload.status === "awaiting_agent_publication" ||
    payload.publicationState === "awaiting_agent_publication" ||
    payload.publication_state === "awaiting_agent_publication";

  return {
    ok: true,
    provider: HEXDNS_PROVIDER_NAME,
    operation,
    challengeFqdn: request.challengeFqdn,
    zone: request.zone,
    recordType: DNS_TXT_RECORD,
    ttl: request.ttl,
    hasTxtValue: operation !== "cleanupStale",
    hasIdempotencyKey: Boolean(requestId),
    requestId,
    status: payload.status ?? body.status ?? "ok",
    providerStatus,
    publicationState: payload.publicationState ?? payload.publication_state,
    agentPublicationPending,
    containsLiveHexDnsEvidence: false,
    ...extra,
  };
}

function isCleanupDeliveryPending(error) {
  return error instanceof HexDnsAdapterError &&
    error.status === 409 &&
    error.details?.managerCode === "ACME_DNS01_INTENT_NOT_CLEANUP_DELIVERED";
}

function managerPayload(body = {}) {
  return body?.data && typeof body.data === "object" ? body.data : body;
}

function createNodeManagerFetch(config, options = {}) {
  let mtlsMaterial;
  try {
    mtlsMaterial = options.loadFiles === false
      ? { ca: null, cert: null, key: null }
      : loadMtlsMaterial(config.transport.mtls);
  } catch (error) {
    throw new HexDnsAdapterError({
      code: "hexdns_tls_material_invalid",
      message: "HexDNS TLS material could not be loaded",
      details: {
        error: redactSensitive(error.message),
      },
    });
  }

  return (url, requestOptions) => nodeManagerRequest(url, requestOptions, {
    config,
    mtlsMaterial,
  });
}

function nodeManagerRequest(url, requestOptions = {}, context) {
  const endpoint = new URL(url);
  const secure = endpoint.protocol === "https:";
  const requestModule = secure ? https : http;
  const body = requestOptions.body;
  const headers = {
    ...(requestOptions.headers ?? {}),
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
      method: requestOptions.method ?? "GET",
      headers,
      timeout: context.config.requestTimeoutMs,
      rejectUnauthorized: true,
      ...(secure && !isIP(endpoint.hostname) ? { servername: endpoint.hostname } : {}),
      minVersion: toNodeTlsVersion(context.config.transport.minVersion),
      ca: secure ? context.mtlsMaterial.ca ?? undefined : undefined,
      cert: secure ? context.mtlsMaterial.cert ?? undefined : undefined,
      key: secure ? context.mtlsMaterial.key ?? undefined : undefined,
    }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => {
        resolve(nodeResponseFrom(response, Buffer.concat(chunks).toString("utf8")));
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

function nodeResponseFrom(response, bodyText) {
  return {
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
  };
}

function toNodeTlsVersion(version) {
  const normalized = String(version ?? "TLS1.3").toUpperCase().replace(/\s+/g, "");
  if (normalized === "TLS1.2") {
    return "TLSv1.2";
  }

  return "TLSv1.3";
}

function resolveToken(config, options) {
  const token = options.token ?? config.auth.token ?? (options.loadFiles === false ? undefined : loadTokenFile(config.auth.tokenFile));
  if (!token) {
    throw new HexDnsAdapterError({
      code: "hexdns_token_missing",
      message: "HexDNS service account token is required",
    });
  }

  return token;
}

function inferAllowedZone(config, challengeFqdn, operation) {
  const zone = config.zones
    .filter((candidate) => challengeUnderZone(challengeFqdn, candidate))
    .sort((left, right) => right.length - left.length)[0];

  if (!zone) {
    throw new HexDnsAdapterError({
      code: "hexdns_zone_not_allowed",
      message: "DNS-01 challenge FQDN is not under an allowed HexDNS zone",
      operation,
      details: {
        challengeFqdn,
        allowedZones: config.zones,
      },
    });
  }

  return zone;
}

function assertAllowedZone(config, zone, operation) {
  if (!config.zones.includes(zone)) {
    throw new HexDnsAdapterError({
      code: "hexdns_zone_not_allowed",
      message: "HexDNS zone is not configured for this adapter",
      operation,
      details: {
        zone,
        allowedZones: config.zones,
      },
    });
  }
}

function challengeUnderZone(challengeFqdn, zone) {
  return challengeFqdn === zone || challengeFqdn.endsWith(`.${zone}`);
}

function buildManagerUrl(managerApiUrl, path) {
  const base = managerApiUrl.endsWith("/") ? managerApiUrl.slice(0, -1) : managerApiUrl;
  return `${base}${HEXDNS_BASE_PATH}${path}`;
}

function normalizeZones(zones) {
  return Array.from(new Set(zones.map(normalizeDnsName).filter(Boolean)));
}

function normalizeDnsName(value) {
  if (typeof value !== "string") {
    return undefined;
  }

  const trimmed = value.trim().toLowerCase().replace(/\.$/, "");
  return trimmed.length > 0 ? trimmed : undefined;
}

function withTrailingDot(value) {
  return value.endsWith(".") ? value : `${value}.`;
}

function numberOrDefault(value, fallback) {
  return Number.isInteger(value) ? value : fallback;
}

function integerConfigOrDefault(value, fallback) {
  if (value === undefined || value === null || value === "") {
    return fallback;
  }
  const number = Number(value);
  return Number.isInteger(number) ? number : value;
}

function positiveIntegerOrDefault(value, fallback) {
  return Number.isInteger(value) && value > 0 ? value : fallback;
}

function positiveIntegerOrUndefined(value) {
  return Number.isInteger(value) && value > 0 ? value : undefined;
}

function sleep(ms) {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

function requestRedaction(request) {
  return {
    knownSensitiveValues: [
      request?.value,
      request?.txtValue,
      request?.txt_value,
      request?.expectedValue,
      request?.expected_value,
    ].filter(Boolean),
  };
}

function managerErrorCode(body) {
  const payload = managerPayload(body);
  if (typeof payload?.code === "string") {
    return payload.code;
  }
  if (typeof payload?.error?.code === "string") {
    return payload.error.code;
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

  return "hexdns_http_error";
}

function issue(path, message, code) {
  return { path, message, code };
}
