import http from "node:http";
import https from "node:https";
import { lstatSync, readFileSync, realpathSync, statSync } from "node:fs";
import { isIP } from "node:net";
import { isAbsolute } from "node:path";

import { redactObject, redactSensitive } from "../../logging/redaction.js";
import { createIdempotencyKey } from "../../transport/transport.js";

export const HEXDNS_APPLICATION_RECORDS_FEATURE_FLAG = "HEXDNS_APPLICATION_RECORDS_ENABLED";
export const HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION = "hexdns-hexshield-application-record-v1";
export const HEXDNS_APPLICATION_RECORDS_BASE_PATH = "/api/v1/integrations/hexshield";
export const HEXDNS_APPLICATION_RECORDS_CLASSIFICATION = "IMPLEMENTED_CONTRACT_VERIFIED_LIVE_EVIDENCE_REQUIRED";
const DEFAULT_MANAGER_REQUEST_TIMEOUT_MS = 30_000;

export const HEXDNS_APPLICATION_RECORDS_METHODS = Object.freeze([
  "GetCapabilities",
  "RequestApplicationRecord",
  "ReleaseApplicationRecord",
  "RequestApplicationRecordRemoval",
  "GetApplicationRecordTombstone",
  "GetApplicationRecordChange",
  "GetApplicationRecordDesiredState",
  "GetApplicationRecordObservedState",
  "GetAuthoritativeVerification",
]);
export const HEXDNS_APPLICATION_RECORDS_REQUIRED_METHODS = Object.freeze([
  "GetCapabilities",
  "RequestApplicationRecord",
  "GetApplicationRecordChange",
  "GetApplicationRecordDesiredState",
  "GetApplicationRecordObservedState",
  "GetAuthoritativeVerification",
]);

const REQUIRED_REQUEST_FIELDS = Object.freeze([
  "serviceIdentity",
  "applicationId",
  "applicationGeneration",
  "applicationOwner",
  "environment",
  "site",
  "zone",
  "fqdn",
  "recordType",
  "values",
  "gatewayClusterId",
  "approvedGatewayVIPs",
  "ttl",
  "correlationId",
  "requestExpiresAt",
  "approvalContext",
]);

const REQUIRED_RELEASE_FIELDS = Object.freeze([
  "serviceIdentity",
  "applicationId",
  "applicationGeneration",
  "zone",
  "fqdn",
  "recordType",
  "values",
  "gatewayClusterId",
  "changeId",
  "correlationId",
  "releaseReason",
]);

const REQUIRED_REMOVAL_FIELDS = Object.freeze([
  "serviceIdentity",
  "applicationId",
  "applicationGeneration",
  "applicationOwner",
  "environment",
  "site",
  "zone",
  "fqdn",
  "recordType",
  "expectedValues",
  "expectedTtl",
  "gatewayClusterId",
  "approvedGatewayVIPs",
  "correlationId",
  "requestExpiresAt",
  "approvalContext",
]);

const ALLOWED_RECORD_TYPES = new Set(["A", "AAAA", "CNAME"]);

export class HexDnsApplicationRecordsError extends Error {
  constructor({
    code,
    message,
    operation = "unknown",
    status = null,
    retryable = false,
    classification = HEXDNS_APPLICATION_RECORDS_CLASSIFICATION,
    details = {},
    redaction = {},
  } = {}) {
    super(message ?? code ?? "HexDNS application-record adapter error");
    this.name = "HexDnsApplicationRecordsError";
    this.code = code ?? "hexdns_application_records_error";
    this.operation = operation;
    this.status = status;
    this.retryable = retryable;
    this.classification = classification;
    this.details = redactObject(details, redaction);
  }

  toJSON() {
    return {
      name: this.name,
      code: this.code,
      message: this.message,
      operation: this.operation,
      status: this.status,
      retryable: this.retryable,
      classification: this.classification,
      details: this.details,
    };
  }
}

export function createHexDnsApplicationRecordsClient(options = {}) {
  const env = envFromOptions(options);
  const enabled = options.enabled ?? env[HEXDNS_APPLICATION_RECORDS_FEATURE_FLAG] === "true";
  const config = enabled ? normalizeApplicationRecordsConfig(options, { env }) : disabledApplicationRecordsConfig(options, { env });

  const client = {
    classification: enabled
      ? HEXDNS_APPLICATION_RECORDS_CLASSIFICATION
      : "BLOCKED_EXTERNAL",
    enabled,
    feature_flag: HEXDNS_APPLICATION_RECORDS_FEATURE_FLAG,
    contract_version: config.contractVersion,
    supported_methods: HEXDNS_APPLICATION_RECORDS_METHODS,

    async GetCapabilities() {
      ensureEnabled(enabled, "GetCapabilities");
      const body = await managerRequest(config, {
        method: "GET",
        path: "/capabilities",
        operation: "GetCapabilities",
      });
      const capabilities = managerPayload(body);
      validateCapabilities(capabilities);
      return redactObject({
        ok: true,
        contractVersion: capabilities.contractVersion,
        product: capabilities.product,
        operations: capabilities.operations,
        applicationRecord: capabilities.applicationRecord,
        dns01: capabilities.dns01,
        authorization: capabilities.authorization,
        truthModel: capabilities.truthModel,
        containsLiveHexDnsEvidence: false,
        requestAcceptedIsLiveProof: false,
      }, config.redaction);
    },

    async RequestApplicationRecord(request = {}) {
      ensureEnabled(enabled, "RequestApplicationRecord");
      const normalized = normalizeApplicationRecordRequest(request);
      const idempotencyKey = request.idempotencyKey ??
        request.idempotency_key ??
        createIdempotencyKey("hexdns-application-record");
      const body = await managerRequest(config, {
        method: "POST",
        path: "/application-records",
        operation: "RequestApplicationRecord",
        idempotencyKey,
        body: normalized,
      });
      return normalizeApplicationRecordResult("RequestApplicationRecord", body, idempotencyKey);
    },

    async ReleaseApplicationRecord(request = {}) {
      ensureEnabled(enabled, "ReleaseApplicationRecord");
      const normalized = normalizeApplicationRecordReleaseRequest(request);
      const idempotencyKey = request.idempotencyKey ??
        request.idempotency_key ??
        createIdempotencyKey("hexdns-application-record-release");
      const body = await managerRequest(config, {
        method: "POST",
        path: `/application-records/${encodeURIComponent(normalized.changeId)}/release`,
        operation: "ReleaseApplicationRecord",
        idempotencyKey,
        body: normalized,
      });
      return normalizeApplicationRecordResult("ReleaseApplicationRecord", body, idempotencyKey);
    },

    async RequestApplicationRecordRemoval(request = {}) {
      ensureEnabled(enabled, "RequestApplicationRecordRemoval");
      const normalized = normalizeApplicationRecordRemovalRequest(request);
      const idempotencyKey = request.idempotencyKey ??
        request.idempotency_key ??
        createIdempotencyKey("hexdns-application-record-removal");
      const body = await managerRequest(config, {
        method: "POST",
        path: "/application-record-removals",
        operation: "RequestApplicationRecordRemoval",
        idempotencyKey,
        body: normalized,
      });
      return normalizeApplicationRecordResult("RequestApplicationRecordRemoval", body, idempotencyKey);
    },

    async GetApplicationRecordTombstone(changeId) {
      ensureEnabled(enabled, "GetApplicationRecordTombstone");
      const body = await readApplicationRecordPath(config, {
        operation: "GetApplicationRecordTombstone",
        changeId,
        suffix: "/tombstone",
        filters: {},
      });
      return redactObject({
        ok: true,
        operation: "GetApplicationRecordTombstone",
        ...managerPayload(body),
        containsLiveHexDnsEvidence: managerPayload(body).removed === true,
        requestAcceptedIsLiveProof: false,
      }, config.redaction);
    },

    async GetApplicationRecordChange(changeId, filters = {}) {
      ensureEnabled(enabled, "GetApplicationRecordChange");
      return getApplicationRecordState(config, {
        operation: "GetApplicationRecordChange",
        changeId,
        suffix: "",
        filters,
      });
    },

    async GetApplicationRecordDesiredState(changeId, filters = {}) {
      ensureEnabled(enabled, "GetApplicationRecordDesiredState");
      const body = await readApplicationRecordPath(config, {
        operation: "GetApplicationRecordDesiredState",
        changeId,
        suffix: "/desired-state",
        filters,
      });
      return redactObject({
        ok: true,
        operation: "GetApplicationRecordDesiredState",
        ...managerPayload(body),
        containsLiveHexDnsEvidence: false,
      }, config.redaction);
    },

    async GetApplicationRecordObservedState(changeId, filters = {}) {
      ensureEnabled(enabled, "GetApplicationRecordObservedState");
      return getApplicationRecordState(config, {
        operation: "GetApplicationRecordObservedState",
        changeId,
        suffix: "/observed-state",
        filters,
      });
    },

    async GetAuthoritativeVerification(changeId, filters = {}) {
      ensureEnabled(enabled, "GetAuthoritativeVerification");
      const body = await readApplicationRecordPath(config, {
        operation: "GetAuthoritativeVerification",
        changeId,
        suffix: "/authoritative-verification",
        filters,
      });
      const payload = managerPayload(body);
      return redactObject({
        ok: true,
        operation: "GetAuthoritativeVerification",
        ...payload,
        containsLiveHexDnsEvidence: payload.authoritativeVerification === "observed",
        requestAcceptedIsLiveProof: false,
      }, config.redaction);
    },
  };

  return client;
}

function envFromOptions(options = {}) {
  if (options.env && typeof options.env === "object") {
    return options.env;
  }
  if (
    Object.hasOwn(options, HEXDNS_APPLICATION_RECORDS_FEATURE_FLAG) ||
    Object.hasOwn(options, "HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL") ||
    Object.hasOwn(options, "HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE") ||
    Object.hasOwn(options, "HEXDNS_APPLICATION_RECORD_SCOPED_TOKEN_FILE") ||
    Object.hasOwn(options, "HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION")
  ) {
    return options;
  }
  return process.env;
}

function normalizeApplicationRecordsConfig(options = {}, { env = process.env } = {}) {
  const source = options.hexdns ?? options.hex_dns ?? options;
  const managerApiUrl = firstNonEmpty(
    options.managerApiUrl,
    source.managerApiUrl,
    source.manager_api_url,
    env.HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL,
    env.HEXDNS_MANAGER_API_URL,
    env.HEXSHIELD_HEXDNS_DNS01_MANAGER_URL,
  );
  const contractVersion = options.contractVersion ??
    source.contractVersion ??
    source.contract_version ??
    env.HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION ??
    HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION;
  const inlineToken = options.token ?? source.token;
  const tokenFile = firstNonEmpty(
    options.tokenFile,
    source.tokenFile,
    source.token_file,
    env.HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE,
    env.HEXDNS_APPLICATION_RECORD_SCOPED_TOKEN_FILE,
    env.HEXDNS_SCOPED_TOKEN_FILE,
  );
  if (inlineToken) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_records_inline_token_forbidden",
      message: "HexDNS application-record automation requires token_file custody, not an inline token",
      operation: "configure",
      details: {
        rawTokenAccepted: false,
        tokenFileRequired: true,
      },
    });
  }
  if (!tokenFile) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_records_token_file_required",
      message: "HexDNS application-record automation requires a scoped token file",
      operation: "configure",
    });
  }
  const token = readSecretFile(tokenFile, "scoped_token");
  const authScheme = options.authScheme ?? source.authScheme ?? source.auth_scheme ?? "Bearer";
  const allowHttp = options.allowHttp === true ||
    source.allow_http === true ||
    env.HEXSHIELD_HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP === "true" ||
    env.HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP === "true";
  const ca = readPublicMaterialFile(
    options.caFile ??
      source.caFile ??
      source.ca_file ??
      source.trustBundleFile ??
      source.trust_bundle_file ??
      env.HEXDNS_MANAGER_CA_FILE ??
      env.HEXDNS_MANAGER_TRUST_BUNDLE_FILE,
    "manager_ca",
  );
  const clientCert = readPublicMaterialFile(
    options.clientCertFile ??
      source.clientCertFile ??
      source.client_cert_file ??
      env.HEXDNS_MANAGER_CLIENT_CERT_FILE,
    "manager_client_certificate",
  );
  const clientKey = readSecretFile(
    options.clientKeyFile ??
      source.clientKeyFile ??
      source.client_key_file ??
      env.HEXDNS_MANAGER_CLIENT_KEY_FILE,
    "manager_client_key",
  );

  if ((clientCert && !clientKey) || (!clientCert && clientKey)) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_records_mtls_config_incomplete",
      message: "HexDNS application-record Manager API mTLS requires both client certificate and client key files",
      operation: "configure",
      details: {
        clientCertificateConfigured: Boolean(clientCert),
        clientKeyConfigured: Boolean(clientKey),
      },
    });
  }

  const fetchImpl = options.fetchImpl ?? null;
  const redaction = { knownSensitiveValues: [token, ca, clientCert, clientKey].filter(Boolean) };
  if (!managerApiUrl && !fetchImpl) {
    return { managerApiUrl: null, fetchImpl, token, authScheme, contractVersion, ca, clientCert, clientKey, redaction };
  }
  if (managerApiUrl) {
    const parsed = new URL(managerApiUrl);
    if (parsed.username || parsed.password) {
      throw new HexDnsApplicationRecordsError({
        code: "hexdns_application_records_manager_url_credentials_forbidden",
        message: "HexDNS application-record Manager API URL must not include credentials",
        operation: "configure",
      });
    }
    if (parsed.search || parsed.hash) {
      throw new HexDnsApplicationRecordsError({
        code: "hexdns_application_records_manager_url_query_fragment_forbidden",
        message: "HexDNS application-record Manager API URL must not include query or fragment",
        operation: "configure",
      });
    }
    if (parsed.protocol !== "https:" && !allowHttp) {
      throw new HexDnsApplicationRecordsError({
        code: "hexdns_application_records_https_required",
        message: "HexDNS application-record Manager API requires HTTPS unless an explicit lab test allows HTTP",
        operation: "configure",
        details: { managerApiUrl },
      });
    }
    return {
      managerApiUrl: parsed.toString().replace(/\/$/, ""),
      fetchImpl,
      token,
      authScheme,
      contractVersion,
      ca,
      clientCert,
      clientKey,
      requestTimeoutMs: normalizeRequestTimeoutMs(
        options.requestTimeoutMs ??
          source.requestTimeoutMs ??
          source.request_timeout_ms ??
          env.HEXSHIELD_HEXDNS_APPLICATION_RECORDS_REQUEST_TIMEOUT_MS ??
          env.HEXSHIELD_HEXDNS_MANAGER_REQUEST_TIMEOUT_MS,
      ),
      redaction,
    };
  }
  return { managerApiUrl, fetchImpl, token, authScheme, contractVersion, ca, clientCert, clientKey, redaction };
}

function normalizeRequestTimeoutMs(value) {
  const number = Number(value ?? DEFAULT_MANAGER_REQUEST_TIMEOUT_MS);
  if (!Number.isInteger(number) || number < 100 || number > 300_000) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_records_request_timeout_invalid",
      message: "HexDNS application-record Manager API request timeout must be between 100 and 300000 milliseconds",
      operation: "configure",
      details: { min_ms: 100, max_ms: 300000 },
    });
  }
  return number;
}

function disabledApplicationRecordsConfig(options = {}, { env = process.env } = {}) {
  const source = options.hexdns ?? options.hex_dns ?? options;
  return {
    managerApiUrl: null,
    fetchImpl: null,
    token: undefined,
    authScheme: "Bearer",
    contractVersion: options.contractVersion ??
      source.contractVersion ??
      source.contract_version ??
      env.HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION ??
      HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
    redaction: {},
  };
}

function readSecretFile(path, kind) {
  return readManagedFile(path, { kind, secret: true });
}

function readPublicMaterialFile(path, kind) {
  return readManagedFile(path, { kind, secret: false });
}

function readManagedFile(path, { kind, secret }) {
  if (!path) {
    return undefined;
  }
  const filePath = String(path);
  if (!isAbsolute(filePath)) {
    throw materialFileError({
      code: "hexdns_application_records_material_file_path_invalid",
      message: "HexDNS application-record material files must use absolute paths",
      kind,
      secret,
    });
  }

  let linkStatus;
  try {
    linkStatus = lstatSync(filePath);
  } catch {
    throw materialFileError({
      code: "hexdns_application_records_material_file_read_failed",
      message: "HexDNS application-record material file could not be inspected",
      kind,
      secret,
    });
  }

  if (linkStatus.isSymbolicLink()) {
    throw materialFileError({
      code: "hexdns_application_records_material_file_symlink_forbidden",
      message: "HexDNS application-record material files must not be symbolic links",
      kind,
      secret,
    });
  }

  let resolvedPath;
  let fileStatus;
  try {
    resolvedPath = realpathSync(filePath);
    fileStatus = statSync(resolvedPath);
  } catch {
    throw materialFileError({
      code: "hexdns_application_records_material_file_read_failed",
      message: "HexDNS application-record material file could not be resolved",
      kind,
      secret,
    });
  }

  if (!fileStatus.isFile()) {
    throw materialFileError({
      code: "hexdns_application_records_material_file_not_regular",
      message: "HexDNS application-record material path must be a regular file",
      kind,
      secret,
    });
  }

  if (secret && process.platform !== "win32" && (fileStatus.mode & 0o077) !== 0) {
    throw materialFileError({
      code: "hexdns_application_records_material_file_permissions_too_broad",
      message: "HexDNS application-record secret material files must be readable only by the owner",
      kind,
      secret,
      details: { mode: modeString(fileStatus.mode) },
    });
  }

  if (secret && typeof process.getuid === "function" && fileStatus.uid !== process.getuid()) {
    throw materialFileError({
      code: "hexdns_application_records_material_file_owner_invalid",
      message: "HexDNS application-record secret material files must be owned by the current user",
      kind,
      secret,
    });
  }

  try {
    return readFileSync(resolvedPath, "utf8").trim();
  } catch {
    throw materialFileError({
      code: "hexdns_application_records_material_file_read_failed",
      message: "HexDNS application-record material file could not be read",
      kind,
      secret,
    });
  }
}

function materialFileError({ code, message, kind, secret, details = {} }) {
  return new HexDnsApplicationRecordsError({
    code,
    message,
    operation: "configure",
    details: {
      kind,
      protectedMaterial: secret,
      ...details,
    },
  });
}

function firstNonEmpty(...values) {
  return values.find((value) => (
    typeof value === "string"
      ? value.trim().length > 0
      : value !== undefined && value !== null
  ));
}

function modeString(mode) {
  return `0${(mode & 0o777).toString(8)}`;
}

function ensureEnabled(enabled, operation) {
  if (enabled) {
    return;
  }
  throw new HexDnsApplicationRecordsError({
    code: "hexdns_application_records_disabled",
    message: "HexDNS application-record automation is disabled; use manual DNS or enable the verified dedicated contract",
    operation,
    classification: "BLOCKED_EXTERNAL",
    details: {
      feature_flag: `${HEXDNS_APPLICATION_RECORDS_FEATURE_FLAG}=true`,
      generic_record_crud_substitute_allowed: false,
    },
  });
}

async function getApplicationRecordState(config, { operation, changeId, suffix, filters }) {
  const body = await readApplicationRecordPath(config, { operation, changeId, suffix, filters });
  return normalizeApplicationRecordResult(operation, body);
}

async function readApplicationRecordPath(config, { operation, changeId, suffix, filters }) {
  const safeChangeId = validateChangeId(changeId, operation);
  const query = applicationRecordQuery(filters);
  return managerRequest(config, {
    method: "GET",
    path: `/application-records/${encodeURIComponent(safeChangeId)}${suffix}${query}`,
    operation,
  });
}

async function managerRequest(config, request) {
  if (!config.fetchImpl && !config.managerApiUrl) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_records_manager_url_required",
      message: "HexDNS application-record Manager API URL is required",
      operation: request.operation,
    });
  }
  if (!config.token) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_records_token_required",
      message: "HexDNS application-record scoped token is required",
      operation: request.operation,
    });
  }
  const knownSensitiveValues = [
    ...(config.redaction?.knownSensitiveValues ?? []),
    ...(request.knownSensitiveValues ?? []),
  ].filter(Boolean);
  const url = config.fetchImpl
    ? `${HEXDNS_APPLICATION_RECORDS_BASE_PATH}${request.path}`
    : `${config.managerApiUrl}${HEXDNS_APPLICATION_RECORDS_BASE_PATH}${request.path}`;
  const headers = {
    accept: "application/json",
    authorization: `${config.authScheme} ${config.token}`,
  };
  if (request.method !== "GET") {
    headers["content-type"] = "application/json";
  }
  if (request.idempotencyKey) {
    headers["Idempotency-Key"] = request.idempotencyKey;
  }

  let response;
  try {
    const fetchImpl = config.fetchImpl ?? createNodeFetch(config);
    response = await fetchImpl(url, {
      method: request.method,
      headers,
      body: request.method === "GET" ? undefined : JSON.stringify(request.body),
    });
  } catch (error) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_records_request_failed",
      message: "HexDNS application-record Manager API request failed",
      operation: request.operation,
      retryable: true,
      details: { url, error: redactSensitive(error.message) },
      redaction: { knownSensitiveValues },
    });
  }

  const body = await readResponseBody(response);
  if (!response.ok) {
    const managerCode = managerErrorCode(body);
    throw new HexDnsApplicationRecordsError({
      code: errorCodeForStatus(response.status, managerCode, request.operation),
      message: managerErrorMessage(body) ?? "HexDNS application-record Manager API returned an error",
      operation: request.operation,
      status: response.status,
      retryable: response.status >= 500,
      details: {
        url,
        status: response.status,
        managerCode,
        response: body,
      },
      redaction: { knownSensitiveValues },
    });
  }
  return redactObject(body ?? {}, { knownSensitiveValues });
}

function normalizeApplicationRecordRequest(request = {}) {
  const missing = REQUIRED_REQUEST_FIELDS.filter((field) => request[field] === undefined || request[field] === null || request[field] === "");
  if (missing.length > 0) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_record_request_invalid",
      message: "HexDNS application-record request is missing required fields",
      operation: "RequestApplicationRecord",
      details: { missing },
    });
  }
  const recordType = String(request.recordType).trim().toUpperCase();
  if (!ALLOWED_RECORD_TYPES.has(recordType)) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_record_type_invalid",
      message: "HexDNS application records allow only A, AAAA, or CNAME",
      operation: "RequestApplicationRecord",
      details: { recordType },
    });
  }
  const values = normalizeUniqueValues(request.values);
  const approvedGatewayVIPs = normalizeUniqueValues(request.approvedGatewayVIPs);
  const requestedValueCount = Array.isArray(request.values) ? request.values.length : 0;
  const approvedGatewayValueCount = Array.isArray(request.approvedGatewayVIPs) ? request.approvedGatewayVIPs.length : 0;
  if (values.length !== requestedValueCount || approvedGatewayVIPs.length !== approvedGatewayValueCount) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_record_duplicate_values",
      message: "HexDNS application-record RRsets must not contain duplicate values",
      operation: "RequestApplicationRecord",
      details: {
        valuesCount: requestedValueCount,
        uniqueValuesCount: values.length,
        approvedGatewayVIPsCount: approvedGatewayValueCount,
        uniqueApprovedGatewayVIPsCount: approvedGatewayVIPs.length,
      },
    });
  }
  if (values.length === 0 || approvedGatewayVIPs.length === 0 || !sameSet(values, approvedGatewayVIPs)) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_record_gateway_values_unapproved",
      message: "application record values must exactly match the approved gateway/VIP RRset",
      operation: "RequestApplicationRecord",
      details: {
        recordType,
        valuesCount: values.length,
        approvedGatewayVIPsCount: approvedGatewayVIPs.length,
      },
    });
  }
  const ttl = Number(request.ttl);
  if (!Number.isInteger(ttl) || ttl < 30 || ttl > 3600) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_record_ttl_invalid",
      message: "HexDNS application-record TTL must be between 30 and 3600 seconds",
      operation: "RequestApplicationRecord",
      details: { ttl: request.ttl },
    });
  }
  if (recordType === "CNAME" && request.cnameApproved !== true) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_record_cname_approval_required",
      message: "CNAME application records require cnameApproved=true",
      operation: "RequestApplicationRecord",
    });
  }
  return {
    serviceIdentity: exactText(request.serviceIdentity, "serviceIdentity"),
    applicationId: exactText(request.applicationId, "applicationId"),
    applicationGeneration: exactText(request.applicationGeneration, "applicationGeneration"),
    applicationOwner: exactText(request.applicationOwner, "applicationOwner"),
    environment: exactText(request.environment, "environment"),
    site: exactText(request.site, "site"),
    ...(request.namespace ? { namespace: exactText(request.namespace, "namespace") } : {}),
    zone: exactText(request.zone, "zone"),
    fqdn: exactText(String(request.fqdn).toLowerCase(), "fqdn"),
    recordType,
    values,
    gatewayClusterId: exactText(request.gatewayClusterId, "gatewayClusterId"),
    approvedGatewayVIPs,
    ttl,
    correlationId: exactText(request.correlationId, "correlationId"),
    requestExpiresAt: exactText(request.requestExpiresAt, "requestExpiresAt"),
    ...(request.cnameApproved !== undefined ? { cnameApproved: request.cnameApproved === true } : {}),
    approvalContext: {
      approvalId: exactText(request.approvalContext?.approvalId, "approvalContext.approvalId"),
      approvedBy: exactText(request.approvalContext?.approvedBy, "approvalContext.approvedBy"),
      ...(request.approvalContext?.approvedAt ? { approvedAt: exactText(request.approvalContext.approvedAt, "approvalContext.approvedAt") } : {}),
      ...(request.approvalContext?.reason ? { reason: exactText(request.approvalContext.reason, "approvalContext.reason") } : {}),
    },
  };
}

function normalizeApplicationRecordReleaseRequest(request = {}) {
  const missing = REQUIRED_RELEASE_FIELDS.filter((field) => request[field] === undefined || request[field] === null || request[field] === "");
  if (missing.length > 0) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_record_release_invalid",
      message: "HexDNS application-record release request is missing required fields",
      operation: "ReleaseApplicationRecord",
      details: { missing },
    });
  }
  const recordType = String(request.recordType).trim().toUpperCase();
  if (!ALLOWED_RECORD_TYPES.has(recordType)) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_record_type_invalid",
      message: "HexDNS application records allow only A, AAAA, or CNAME",
      operation: "ReleaseApplicationRecord",
      details: { recordType },
    });
  }
  const values = normalizeUniqueValues(request.values);
  const requestedValueCount = Array.isArray(request.values) ? request.values.length : 0;
  if (values.length === 0 || values.length !== requestedValueCount) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_record_release_values_invalid",
      message: "HexDNS application-record release requires the exact owned RRset values",
      operation: "ReleaseApplicationRecord",
      details: {
        valuesCount: requestedValueCount,
        uniqueValuesCount: values.length,
      },
    });
  }
  return {
    serviceIdentity: exactText(request.serviceIdentity, "serviceIdentity", "ReleaseApplicationRecord"),
    applicationId: exactText(request.applicationId, "applicationId", "ReleaseApplicationRecord"),
    applicationGeneration: exactText(request.applicationGeneration, "applicationGeneration", "ReleaseApplicationRecord"),
    zone: exactText(request.zone, "zone", "ReleaseApplicationRecord"),
    fqdn: exactText(String(request.fqdn).toLowerCase(), "fqdn", "ReleaseApplicationRecord"),
    recordType,
    values,
    gatewayClusterId: exactText(request.gatewayClusterId, "gatewayClusterId", "ReleaseApplicationRecord"),
    changeId: validateChangeId(request.changeId, "ReleaseApplicationRecord"),
    correlationId: exactText(request.correlationId, "correlationId", "ReleaseApplicationRecord"),
    releaseReason: exactText(request.releaseReason, "releaseReason", "ReleaseApplicationRecord"),
  };
}

function normalizeApplicationRecordRemovalRequest(request = {}) {
  const missing = REQUIRED_REMOVAL_FIELDS.filter((field) => request[field] === undefined || request[field] === null || request[field] === "");
  if (missing.length > 0) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_record_removal_invalid",
      message: "HexDNS application-record removal request is missing required fields",
      operation: "RequestApplicationRecordRemoval",
      details: { missing },
    });
  }
  const recordType = String(request.recordType).trim().toUpperCase();
  if (!ALLOWED_RECORD_TYPES.has(recordType)) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_record_type_invalid",
      message: "HexDNS application-record removals allow only A, AAAA, or CNAME",
      operation: "RequestApplicationRecordRemoval",
    });
  }
  const expectedValues = normalizeUniqueValues(request.expectedValues);
  const approvedGatewayVIPs = normalizeUniqueValues(request.approvedGatewayVIPs);
  if (expectedValues.length === 0 || expectedValues.length !== request.expectedValues.length || !sameSet(expectedValues, approvedGatewayVIPs)) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_record_removal_values_invalid",
      message: "HexDNS removal must bind the exact complete approved gateway RRset",
      operation: "RequestApplicationRecordRemoval",
    });
  }
  const expectedTtl = Number(request.expectedTtl);
  if (!Number.isInteger(expectedTtl) || expectedTtl < 30 || expectedTtl > 3600) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_record_removal_ttl_invalid",
      message: "HexDNS removal expectedTtl must be between 30 and 3600 seconds",
      operation: "RequestApplicationRecordRemoval",
    });
  }
  return {
    serviceIdentity: exactText(request.serviceIdentity, "serviceIdentity"),
    applicationId: exactText(request.applicationId, "applicationId"),
    applicationGeneration: exactText(request.applicationGeneration, "applicationGeneration"),
    applicationOwner: exactText(request.applicationOwner, "applicationOwner"),
    environment: exactText(request.environment, "environment"),
    site: exactText(request.site, "site"),
    ...(request.namespace ? { namespace: exactText(request.namespace, "namespace") } : {}),
    zone: exactText(request.zone, "zone"),
    fqdn: exactText(String(request.fqdn).toLowerCase(), "fqdn"),
    recordType,
    expectedValues,
    expectedTtl,
    gatewayClusterId: exactText(request.gatewayClusterId, "gatewayClusterId"),
    approvedGatewayVIPs,
    correlationId: exactText(request.correlationId, "correlationId"),
    requestExpiresAt: exactText(request.requestExpiresAt, "requestExpiresAt"),
    ...(request.cnameApproved !== undefined ? { cnameApproved: request.cnameApproved === true } : {}),
    approvalContext: {
      approvalId: exactText(request.approvalContext?.approvalId, "approvalContext.approvalId"),
      approvedBy: exactText(request.approvalContext?.approvedBy, "approvalContext.approvedBy"),
      ...(request.approvalContext?.approvedAt ? { approvedAt: exactText(request.approvalContext.approvedAt, "approvalContext.approvedAt") } : {}),
      ...(request.approvalContext?.reason ? { reason: exactText(request.approvalContext.reason, "approvalContext.reason") } : {}),
    },
  };
}

function normalizeApplicationRecordResult(operation, body = {}, idempotencyKey = null) {
  const payload = managerPayload(body);
  const result = {
    ok: true,
    operation,
    requestId: payload.requestId ?? idempotencyKey ?? null,
    changeId: payload.changeId ?? null,
    contractVersion: payload.contractVersion ?? null,
    zone: payload.zone ?? null,
    fqdn: payload.fqdn ?? null,
    recordType: payload.recordType ?? null,
    values: payload.values ?? [],
    ttl: payload.ttl ?? null,
    deliveryStatus: payload.deliveryStatus ?? null,
    agentStatus: payload.agentStatus ?? null,
    appliedStatus: payload.appliedStatus ?? null,
    authoritativeVerification: payload.authoritativeVerification ?? null,
    convergenceState: payload.convergenceState ?? null,
    driftResult: payload.driftResult ?? null,
    failureCode: payload.failureCode ?? null,
    retryable: payload.retryable === true,
    auditEvidenceReference: payload.auditEvidenceReference ?? null,
    links: payload.links ?? {},
    desiredRecordSet: payload.desiredRecordSet ?? null,
    observedState: payload.observedState ?? null,
    raw: payload,
    containsLiveHexDnsEvidence: payload.authoritativeVerification === "observed",
    requestAcceptedIsLiveProof: false,
    genericRecordCrudSubstituteAllowed: false,
  };
  validateApplicationRecordResult(result, operation);
  return redactObject(result);
}

function validateCapabilities(capabilities = {}) {
  const missingOperations = HEXDNS_APPLICATION_RECORDS_REQUIRED_METHODS.filter((operation) => !capabilities.operations?.includes(operation));
  if (
    capabilities.product !== "HexDNS" ||
    capabilities.contractVersion !== HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION ||
    missingOperations.length > 0 ||
    capabilities.applicationRecord?.completeRRSetRequired !== true ||
    capabilities.applicationRecord?.approvedGatewayVIPRequired !== true ||
    capabilities.applicationRecord?.broadZoneAdministration !== false
  ) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_records_capabilities_invalid",
      message: "HexDNS application-record capabilities do not satisfy HexShield requirements",
      operation: "GetCapabilities",
      details: {
        product: capabilities.product,
        contractVersion: capabilities.contractVersion,
        missingOperations,
        completeRRSetRequired: capabilities.applicationRecord?.completeRRSetRequired,
        approvedGatewayVIPRequired: capabilities.applicationRecord?.approvedGatewayVIPRequired,
        broadZoneAdministration: capabilities.applicationRecord?.broadZoneAdministration,
      },
    });
  }
}

function validateApplicationRecordResult(result, operation) {
  if (result.contractVersion && result.contractVersion !== HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_record_contract_version_mismatch",
      message: "HexDNS application-record response contract version is not supported",
      operation,
      details: { contractVersion: result.contractVersion },
    });
  }
  if ((operation === "RequestApplicationRecord" || operation === "ReleaseApplicationRecord" || operation === "RequestApplicationRecordRemoval") && !result.changeId) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_record_response_invalid",
      message: "HexDNS application-record response is missing changeId",
      operation,
    });
  }
}

function validateChangeId(changeId, operation) {
  const value = String(changeId ?? "").trim();
  if (!/^[A-Za-z0-9._:-]{1,200}$/.test(value)) {
    throw new HexDnsApplicationRecordsError({
      code: "hexdns_application_record_change_id_invalid",
      message: "HexDNS application-record changeId is invalid",
      operation,
    });
  }
  return value;
}

function applicationRecordQuery(filters = {}) {
  const params = new URLSearchParams();
  if (filters.fqdn) {
    params.set("fqdn", String(filters.fqdn));
  }
  if (filters.recordType ?? filters.record_type) {
    params.set("recordType", String(filters.recordType ?? filters.record_type).toUpperCase());
  }
  const text = params.toString();
  return text ? `?${text}` : "";
}

function createNodeFetch(config = {}) {
  return (url, requestOptions = {}) => {
    const endpoint = new URL(url);
    const secure = endpoint.protocol === "https:";
    const requestModule = secure ? https : http;
    const body = requestOptions.body;
    const headers = { ...(requestOptions.headers ?? {}) };
    if (body !== undefined && !Object.hasOwn(headers, "content-length")) {
      headers["content-length"] = Buffer.byteLength(String(body));
    }
    return new Promise((resolve, reject) => {
      const req = requestModule.request({
        protocol: endpoint.protocol,
        hostname: endpoint.hostname,
        port: endpoint.port || (secure ? 443 : 80),
        path: `${endpoint.pathname}${endpoint.search}`,
        method: requestOptions.method ?? "GET",
        headers,
        timeout: config.requestTimeoutMs,
        rejectUnauthorized: true,
        ...(secure && !isIP(endpoint.hostname) ? { servername: endpoint.hostname } : {}),
        minVersion: "TLSv1.3",
        ...(secure && config.ca ? { ca: config.ca } : {}),
        ...(secure && config.clientCert ? { cert: config.clientCert } : {}),
        ...(secure && config.clientKey ? { key: config.clientKey } : {}),
      }, (response) => {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(chunk));
        response.on("end", () => resolve(nodeResponseFrom(response, Buffer.concat(chunks).toString("utf8"))));
      });
      req.on("timeout", () => req.destroy(new Error("HexDNS application-record Manager API request timed out")));
      req.on("error", reject);
      if (body !== undefined) {
        req.write(body);
      }
      req.end();
    });
  };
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

async function readResponseBody(response) {
  const contentType = response.headers?.get?.("content-type") ?? "";
  try {
    if (contentType.includes("application/json") && typeof response.json === "function") {
      return await response.json();
    }
    if (typeof response.text === "function") {
      const text = await response.text();
      return text ? JSON.parse(text) : {};
    }
  } catch (error) {
    return { parseError: redactSensitive(error.message) };
  }
  return {};
}

function managerPayload(body = {}) {
  return body?.data && typeof body.data === "object" ? body.data : body;
}

function managerErrorCode(body) {
  const payload = managerPayload(body);
  if (typeof payload?.code === "string") {
    return payload.code;
  }
  if (typeof payload?.error?.code === "string") {
    return payload.error.code;
  }
  if (Array.isArray(body?.errors)) {
    return body.errors.find((entry) => typeof entry?.code === "string")?.code;
  }
  return undefined;
}

function managerErrorMessage(body) {
  const payload = managerPayload(body);
  if (typeof payload?.message === "string") {
    return payload.message;
  }
  if (typeof payload?.error?.message === "string") {
    return payload.error.message;
  }
  if (Array.isArray(body?.errors)) {
    return body.errors.find((entry) => typeof entry?.message === "string")?.message;
  }
  return undefined;
}

function errorCodeForStatus(status, managerCode, operation = "unknown") {
  if (managerCode === "HEXSHIELD_APP_RECORD_CHANGE_SETS_DISABLED") {
    return "hexdns_application_record_change_sets_disabled";
  }
  if (managerCode === "HEXSHIELD_APP_RECORD_SOA_UNAVAILABLE") {
    return "hexdns_application_record_soa_unavailable";
  }
  if (managerCode === "HEXSHIELD_APP_RECORD_PROVIDER_MUTATION_UNRESOLVED") {
    return "hexdns_application_record_provider_mutation_unresolved";
  }
  if (status === 401) {
    return "hexdns_application_records_unauthorized";
  }
  if (status === 403) {
    return "hexdns_application_records_forbidden";
  }
  if (status === 404 && operation === "RequestApplicationRecord" && managerCode === "NOT_FOUND") {
    return "hexdns_application_record_zone_not_found";
  }
  if (status === 404) {
    return "hexdns_application_record_not_found";
  }
  if (status === 409) {
    return "hexdns_application_record_conflict";
  }
  return "hexdns_application_records_http_error";
}

function exactText(value, field, operation = "RequestApplicationRecord") {
  const text = String(value ?? "");
  if (text.length < 1 || text.length > 512 || text !== text.trim() || /[\x00-\x1F\x7F-\x9F\uFFFD]/u.test(text)) {
    throw new HexDnsApplicationRecordsError({
      code: operation === "ReleaseApplicationRecord"
        ? "hexdns_application_record_release_invalid"
        : "hexdns_application_record_request_invalid",
      message: `HexDNS application-record field ${field} is invalid`,
      operation,
      details: { field },
    });
  }
  return text;
}

function normalizeUniqueValues(values) {
  return Array.isArray(values) ? [...new Set(values.map((value) => exactText(value, "values")))] : [];
}

function sameSet(left, right) {
  if (left.length !== right.length) {
    return false;
  }
  const rightSet = new Set(right);
  return left.every((value) => rightSet.has(value));
}
