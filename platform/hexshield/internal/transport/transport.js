import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";

import {
  isProductionLikeEnvironment,
  profileAllowsPlainHttp,
  resolveEffectivePolicy,
} from "../policy/profiles.js";
import { redactObject, redactSensitive } from "../logging/redaction.js";

const DEFAULT_TIMEOUT_MS = 30000;
const MAX_TIMEOUT_MS = 300000;
const LEGACY_TLS = new Set(["SSLV2", "SSLV3", "TLS1.0", "TLS1.1"]);
const TLS_VERSION_TO_NODE = new Map([
  ["TLS1.2", "TLSv1.2"],
  ["TLS1.3", "TLSv1.3"],
]);

export class TransportPolicyError extends Error {
  constructor(issues, message = "HexShield transport policy validation failed") {
    super(message);
    this.name = "TransportPolicyError";
    this.issues = issues;
  }
}

export function createSecureTransportPlan(config, options = {}) {
  const normalized = normalizeTransportConfig(config);
  const validation = validateTransportConfig(normalized);
  if (!validation.valid) {
    throw new TransportPolicyError(validation.issues);
  }

  const loaded = options.loadFiles === false ? emptyLoadedMaterial() : loadTransportMaterial(normalized);
  const headers = buildTransportHeaders(normalized, loaded, options);
  const idempotencyKey = options.idempotencyKey ?? createIdempotencyKey(options.idempotencyPrefix);
  headers["Idempotency-Key"] = idempotencyKey;

  const endpoint = new URL(normalized.endpointUrl);
  const agentOptions = buildAgentOptions(normalized, loaded);

  return {
    endpoint: endpoint.toString(),
    timeoutMs: normalized.timeoutMs,
    method: normalized.method,
    headers,
    idempotencyKey,
    agentOptions,
    materialLoaded: {
      token: loaded.token !== null,
      ca: loaded.ca !== null,
      cert: loaded.cert !== null,
      key: loaded.key !== null,
    },
    redaction: {
      knownSensitiveValues: [
        loaded.token,
        loaded.ca,
        loaded.cert,
        loaded.key,
        headers.authorization,
        headers.Authorization,
      ].filter(Boolean),
    },
  };
}

export function createTransportConfigFromHexShield(config, options = {}) {
  const endpointUrl =
    options.endpointUrl ??
    config.dns?.manager_api_url ??
    config.ca?.acme_directory_url ??
    config.tls_policy?.endpoint_url;
  const tokenFile = options.tokenFile ?? config.dns?.auth?.token_file ?? config.auth?.token_file;
  const mtls = config.mtls ?? {};

  return normalizeTransportConfig({
    environment: options.environment ?? config.environment,
    profile: options.profile ?? config.profile,
    endpointUrl,
    timeoutMs: options.timeoutMs,
    method: options.method,
    tls: {
      minVersion: config.tls_policy?.min_version,
      allowTls12Fallback: config.tls_policy?.allow_tls12_fallback,
      tls12Exception: config.tls_policy?.tls12_exception,
      verifyServerName: config.tls_policy?.verify_server_name,
      insecureSkipVerify: config.tls_policy?.insecureSkipVerify,
      rejectUnauthorized: config.tls_policy?.rejectUnauthorized,
      caFile: options.caFile ?? mtls.ca_file ?? config.ca?.trust_bundle_path,
      serverName: options.serverName,
    },
    mtls: {
      enabled: mtls.enabled,
      clientAuth: mtls.client_auth,
      requireClientCertificate: mtls.require_client_certificate,
      verifyClientCertificate: mtls.verify_client_certificate,
      certFile: options.certFile ?? mtls.cert_file,
      keyFile: options.keyFile ?? mtls.key_file,
      caFile: options.caFile ?? mtls.ca_file ?? config.ca?.trust_bundle_path,
    },
    auth: {
      tokenFile,
      scheme: options.authScheme,
    },
  });
}

export function validateTransportConfig(config) {
  const normalized = normalizeTransportConfig(config);
  const issues = [];
  const policy = resolveEffectivePolicy({
    environment: normalized.environment,
    profile: normalized.profile,
    tls_policy: {
      min_version: normalized.tls.minVersion,
      allow_tls12_fallback: normalized.tls.allowTls12Fallback,
    },
    mtls: {
      enabled: normalized.mtls.enabled,
      client_auth: normalized.mtls.clientAuth,
    },
  });

  let endpoint = null;
  if (!normalized.endpointUrl) {
    issues.push(issue("endpointUrl", "endpointUrl is required", "endpoint_required"));
  } else {
    try {
      endpoint = new URL(normalized.endpointUrl);
    } catch {
      issues.push(issue("endpointUrl", "endpointUrl must be an absolute URL", "endpoint_invalid"));
    }
  }

  if (endpoint) {
    validateEndpoint(endpoint, normalized, policy, issues);
  }

  validateTimeout(normalized, issues);
  validateTlsPolicy(normalized, issues);
  validateMtlsPolicy(normalized, policy, issues);

  return {
    valid: issues.length === 0,
    issues,
    config: issues.length === 0 ? normalized : null,
  };
}

export function loadTokenFile(tokenFile) {
  if (!tokenFile) {
    return null;
  }

  let token;
  try {
    token = readFileSync(tokenFile, "utf8").trim();
  } catch (error) {
    throw new TransportPolicyError([
      issue("auth.tokenFile", `token file could not be read: ${redactSensitive(error.message)}`, "token_file_read_failed"),
    ]);
  }

  if (!token) {
    throw new TransportPolicyError([
      issue("auth.tokenFile", "token file is empty", "token_file_empty"),
    ]);
  }

  return token;
}

export function loadMtlsMaterial(mtls) {
  const cert = readOptionalMaterialFile(mtls.certFile, "mtls.certFile", "client certificate");
  const key = readOptionalMaterialFile(mtls.keyFile, "mtls.keyFile", "client key");
  const ca = readOptionalMaterialFile(mtls.caFile, "mtls.caFile", "CA bundle");

  return { cert, key, ca };
}

export function createIdempotencyKey(prefix = "sck") {
  return `${prefix}-${randomUUID()}`;
}

export function describeTransportPlan(plan) {
  return redactObject({
    endpoint: plan.endpoint,
    timeoutMs: plan.timeoutMs,
    method: plan.method,
    headers: plan.headers,
    agentOptions: plan.agentOptions,
    materialLoaded: plan.materialLoaded,
  }, plan.redaction);
}

export function normalizeTransportConfig(config = {}) {
  const tls = config.tls ?? {};
  const mtls = config.mtls ?? {};
  const auth = config.auth ?? {};

  return {
    environment: config.environment,
    profile: config.profile,
    endpointUrl: config.endpointUrl,
    method: config.method ?? "GET",
    timeoutMs: config.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    tls: {
      minVersion: tls.minVersion ?? tls.min_version ?? "TLS1.3",
      allowTls12Fallback: tls.allowTls12Fallback ?? tls.allow_tls12_fallback ?? false,
      tls12Exception: tls.tls12Exception ?? tls.tls12_exception,
      verifyServerName: tls.verifyServerName ?? tls.verify_server_name ?? true,
      insecureSkipVerify: tls.insecureSkipVerify ?? false,
      rejectUnauthorized: tls.rejectUnauthorized ?? true,
      caFile: tls.caFile ?? tls.ca_file,
      serverName: tls.serverName ?? tls.server_name,
    },
    mtls: {
      enabled: mtls.enabled ?? false,
      clientAuth: mtls.clientAuth ?? mtls.client_auth ?? "none",
      requireClientCertificate:
        mtls.requireClientCertificate ?? mtls.require_client_certificate ?? false,
      verifyClientCertificate: mtls.verifyClientCertificate ?? mtls.verify_client_certificate ?? true,
      certFile: mtls.certFile ?? mtls.cert_file,
      keyFile: mtls.keyFile ?? mtls.key_file,
      caFile: mtls.caFile ?? mtls.ca_file ?? tls.caFile ?? tls.ca_file,
    },
    auth: {
      tokenFile: auth.tokenFile ?? auth.token_file,
      scheme: auth.scheme ?? "Bearer",
    },
  };
}

function validateEndpoint(endpoint, config, policy, issues) {
  if (!["https:", "http:"].includes(endpoint.protocol)) {
    issues.push(issue("endpointUrl", "endpointUrl must use https:// or explicit dev/lab http://", "endpoint_protocol_invalid"));
    return;
  }

  const http = endpoint.protocol === "http:";
  const productionLike = isProductionLikeEnvironment(config.environment);
  if (http && productionLike) {
    issues.push(issue("endpointUrl", "plain HTTP is forbidden in stage and production", "production_http_forbidden"));
  }

  if (http && !profileAllowsPlainHttp(config.profile, config.environment)) {
    issues.push(issue("endpointUrl", "plain HTTP is allowed only by dev-local in dev or lab", "http_not_allowed"));
  }

  if (http && policy?.httpsRequired) {
    issues.push(issue("endpointUrl", "selected profile requires HTTPS transport", "https_required"));
  }
}

function validateTimeout(config, issues) {
  if (!Number.isInteger(config.timeoutMs) || config.timeoutMs <= 0 || config.timeoutMs > MAX_TIMEOUT_MS) {
    issues.push(
      issue(
        "timeoutMs",
        `timeoutMs must be an integer from 1 through ${MAX_TIMEOUT_MS}`,
        "timeout_invalid",
      ),
    );
  }
}

function validateTlsPolicy(config, issues) {
  const minVersion = normalizeTlsVersion(config.tls.minVersion);
  if (LEGACY_TLS.has(minVersion)) {
    issues.push(issue("tls.minVersion", "SSLv2, SSLv3, TLS 1.0, and TLS 1.1 are forbidden", "legacy_tls_forbidden"));
  }

  if (!TLS_VERSION_TO_NODE.has(minVersion)) {
    issues.push(issue("tls.minVersion", "TLS minimum version must be TLS1.2 or TLS1.3", "tls_min_version_invalid"));
  }

  if (isProductionLikeEnvironment(config.environment) && minVersion === "TLS1.2" && !hasApprovedTls12Exception(config.tls)) {
    issues.push(
      issue(
        "tls.tls12Exception",
        "TLS 1.2 in stage or production requires an approved exception",
        "tls12_exception_required",
      ),
    );
  }

  if (config.tls.insecureSkipVerify === true) {
    issues.push(issue("tls.insecureSkipVerify", "insecureSkipVerify is forbidden", "insecure_skip_verify_forbidden"));
  }

  if (config.tls.rejectUnauthorized === false) {
    issues.push(issue("tls.rejectUnauthorized", "rejectUnauthorized=false is forbidden", "reject_unauthorized_false"));
  }

  if (config.tls.verifyServerName === false) {
    issues.push(issue("tls.verifyServerName", "server name verification cannot be disabled", "server_name_verification_disabled"));
  }
}

function validateMtlsPolicy(config, policy, issues) {
  const mtlsRequired = policy?.mtlsRequired === true || policy?.clientCertificateRequired === true;
  if (mtlsRequired && config.mtls.enabled !== true) {
    issues.push(issue("mtls.enabled", "selected profile requires mTLS to be enabled", "mtls_required"));
  }

  if (mtlsRequired && !clientCertificateRequired(config.mtls)) {
    issues.push(issue("mtls.clientAuth", "selected profile requires client certificate authentication", "client_auth_required"));
  }

  if (config.mtls.enabled === true || mtlsRequired) {
    if (!config.mtls.certFile) {
      issues.push(issue("mtls.certFile", "mTLS client certificate file is required", "mtls_cert_file_required"));
    }

    if (!config.mtls.keyFile) {
      issues.push(issue("mtls.keyFile", "mTLS client key file is required", "mtls_key_file_required"));
    }
  }

  if (config.mtls.verifyClientCertificate === false) {
    issues.push(
      issue(
        "mtls.verifyClientCertificate",
        "client certificate verification cannot be disabled",
        "mtls_verification_disabled",
      ),
    );
  }
}

function buildTransportHeaders(config, loaded, options) {
  const headers = { ...(options.headers ?? {}) };
  if (loaded.token !== null) {
    headers.authorization = `${config.auth.scheme} ${loaded.token}`;
  }

  return headers;
}

function buildAgentOptions(config, loaded) {
  return {
    minVersion: TLS_VERSION_TO_NODE.get(normalizeTlsVersion(config.tls.minVersion)),
    rejectUnauthorized: true,
    servername: config.tls.serverName,
    ca: loaded.ca,
    cert: loaded.cert,
    key: loaded.key,
  };
}

function loadTransportMaterial(config) {
  const token = loadTokenFile(config.auth.tokenFile);
  const mtls = loadMtlsMaterial(config.mtls);
  const ca = mtls.ca ?? readOptionalMaterialFile(config.tls.caFile, "tls.caFile", "CA bundle");

  return {
    token,
    ca,
    cert: mtls.cert,
    key: mtls.key,
  };
}

function readOptionalMaterialFile(filePath, path, label) {
  if (!filePath) {
    return null;
  }

  try {
    return readFileSync(filePath, "utf8");
  } catch (error) {
    throw new TransportPolicyError([
      issue(path, `${label} file could not be read: ${redactSensitive(error.message)}`, "material_file_read_failed"),
    ]);
  }
}

function emptyLoadedMaterial() {
  return {
    token: null,
    ca: null,
    cert: null,
    key: null,
  };
}

function hasApprovedTls12Exception(tls) {
  const exception = tls.tls12Exception;
  const approvalDate = parseApprovalTimestamp(exception?.approvalDate ?? exception?.approval_date);
  const reviewDate = parseApprovalTimestamp(
    exception?.expiryOrReviewDate ??
      exception?.expiry_or_review_date,
  );
  const now = new Date();
  return (
    tls.allowTls12Fallback === true &&
    Boolean(exception) &&
    exception.approved === true &&
    typeof exception.ticket === "string" &&
    exception.ticket.trim().length > 0 &&
    approvalDate !== null &&
    reviewDate !== null &&
    approvalDate <= now &&
    reviewDate > approvalDate &&
    reviewDate > now
  );
}

function parseApprovalTimestamp(value) {
  if (typeof value !== "string") {
    return null;
  }
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?(?:Z|[+-]\d{2}:\d{2})$/.test(value)) {
    return null;
  }
  const timestamp = new Date(value);
  return Number.isNaN(timestamp.getTime()) ? null : timestamp;
}

function clientCertificateRequired(mtls) {
  return mtls.clientAuth === "required" || mtls.requireClientCertificate === true;
}

function normalizeTlsVersion(value) {
  return String(value).toUpperCase().replace(/\s+/g, "").replace(/^TLSV/, "TLS");
}

function issue(path, message, code) {
  return { path, message, code };
}
