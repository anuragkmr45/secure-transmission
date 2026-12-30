import {
  chmodSync,
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  lstatSync,
  openSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { dirname, isAbsolute, parse, resolve } from "node:path";

import { REDACTED, redactSensitive } from "../../logging/redaction.js";

export const HEXDNS_CREDENTIAL_KINDS = Object.freeze({
  DNS01: "dns01",
  APPLICATION_RECORDS: "application-records",
});

export const HEXDNS_DNS01_CAPABILITIES_PATH = "/api/v1/integrations/acme-dns01/capabilities";
export const HEXDNS_APPLICATION_RECORD_CAPABILITIES_PATH = "/api/v1/integrations/hexshield/capabilities";

const DEFAULT_VALIDATE_TIMEOUT_MS = 5000;
const MAX_TOKEN_BYTES = 8192;

export class HexDnsCredentialSetupError extends Error {
  constructor(code, message, { statusCode = 400, details = {} } = {}) {
    super(message);
    this.name = "HexDnsCredentialSetupError";
    this.code = code;
    this.statusCode = statusCode;
    this.details = details;
  }
}

export function hexdnsCredentialStatus(env = process.env) {
  return {
    dns01: credentialStatusForPath({
      managerUrl: dns01ManagerUrl(env),
      tokenFile: dns01TokenFile(env),
    }),
    applicationRecords: credentialStatusForPath({
      managerUrl: applicationRecordsManagerUrl(env),
      tokenFile: applicationRecordsTokenFile(env),
    }),
  };
}

export function saveHexDnsCredential({ kind, token }, { env = process.env } = {}) {
  const normalizedKind = normalizeCredentialKind(kind);
  const normalizedToken = normalizeTokenInput(token);
  const tokenFile = credentialTokenFile(normalizedKind, env);
  const target = validateCredentialTarget(tokenFile);

  const openFlags = constants.O_WRONLY |
    constants.O_CREAT |
    constants.O_TRUNC |
    (constants.O_NOFOLLOW ?? 0);
  const fileDescriptor = openSync(target, openFlags, 0o600);
  try {
    writeFileSync(fileDescriptor, `${normalizedToken}\n`, { encoding: "utf8" });
    fchmodSync(fileDescriptor, 0o600);
  } finally {
    closeSync(fileDescriptor);
  }
  chmodSync(target, 0o600);
  assertOwnerOnlyRegularFile(target);

  return {
    ok: true,
    kind: normalizedKind,
    tokenRecorded: true,
    rawTokenReturned: false,
    token: REDACTED,
    tokenFileMode: "0600",
  };
}

export async function validateHexDnsCredentialSetup({
  env = process.env,
  fetchImpl = globalThis.fetch,
} = {}) {
  if (typeof fetchImpl !== "function") {
    throw new HexDnsCredentialSetupError(
      "hexdns_validate_fetch_unavailable",
      "HexDNS validation requires a fetch implementation",
      { statusCode: 503 },
    );
  }

  const dns01 = await validateDns01Credential({ env, fetchImpl });
  const applicationRecords = await validateApplicationRecordsCredential({ env, fetchImpl });
  return {
    ok: dns01.ok && applicationRecords.ok,
    dns01,
    applicationRecords,
    managerOnly: true,
    directPowerDnsAccess: false,
    directHexDnsDatabaseAccess: false,
    zoneFileAccess: false,
  };
}

export function hexdnsCredentialActionDetails(code, correlationId = null, extra = {}) {
  return {
    code: safeDetailCode(code, "hexdns_integration_action"),
    user_impact: "HexDNS integration credential state may be unchanged.",
    existing_traffic: "Existing application traffic is unchanged.",
    raw_token_returned: false,
    token_stored_in_database: false,
    token_logged: false,
    powerdns_access: false,
    hexdns_database_access: false,
    zone_file_access: false,
    correlation_id: correlationId,
    ...redactedFlatDetails(extra),
  };
}

function credentialStatusForPath({ managerUrl, tokenFile }) {
  const managerUrlConfigured = Boolean(normalizeOptionalText(managerUrl));
  const tokenFileConfigured = Boolean(normalizeOptionalText(tokenFile));
  const base = {
    managerUrlConfigured,
    tokenFileConfigured,
    tokenPresent: false,
    ownerOnlyMode: false,
    symlink: false,
    status: managerUrlConfigured && tokenFileConfigured ? "configured" : "missing_configuration",
  };

  if (!tokenFileConfigured) {
    return base;
  }

  try {
    const file = inspectCredentialFile(tokenFile);
    return {
      ...base,
      tokenPresent: file.present,
      ownerOnlyMode: file.ownerOnlyMode,
      symlink: file.symlink,
      status: file.present && file.ownerOnlyMode && !file.symlink
        ? base.status
        : "token_file_not_ready",
    };
  } catch {
    return {
      ...base,
      status: "token_file_not_ready",
    };
  }
}

async function validateDns01Credential({ env, fetchImpl }) {
  const status = credentialStatusForPath({
    managerUrl: dns01ManagerUrl(env),
    tokenFile: dns01TokenFile(env),
  });
  if (!status.managerUrlConfigured || !status.tokenFileConfigured || !status.tokenPresent) {
    return validationMissing("dns01", status);
  }
  const zone = normalizeOptionalText(env.HEXSHIELD_HEXDNS_DNS01_ZONE);
  const path = zone
    ? `${HEXDNS_DNS01_CAPABILITIES_PATH}?zone=${encodeURIComponent(withTrailingDot(zone))}`
    : HEXDNS_DNS01_CAPABILITIES_PATH;
  return validateCredentialCapability({
    kind: "dns01",
    managerUrl: dns01ManagerUrl(env),
    tokenFile: dns01TokenFile(env),
    path,
    allowHttp: envFlag(env, "HEXSHIELD_HEXDNS_DNS01_ALLOW_HTTP"),
    timeoutMs: env.HEXSHIELD_HEXDNS_VALIDATE_TIMEOUT_MS,
    fetchImpl,
  });
}

async function validateApplicationRecordsCredential({ env, fetchImpl }) {
  const status = credentialStatusForPath({
    managerUrl: applicationRecordsManagerUrl(env),
    tokenFile: applicationRecordsTokenFile(env),
  });
  if (!status.managerUrlConfigured || !status.tokenFileConfigured || !status.tokenPresent) {
    return validationMissing("application-records", status);
  }
  return validateCredentialCapability({
    kind: "application-records",
    managerUrl: applicationRecordsManagerUrl(env),
    tokenFile: applicationRecordsTokenFile(env),
    path: HEXDNS_APPLICATION_RECORD_CAPABILITIES_PATH,
    allowHttp: envFlag(env, "HEXSHIELD_HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP") ||
      envFlag(env, "HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP") ||
      envFlag(env, "HEXSHIELD_HEXDNS_DNS01_ALLOW_HTTP"),
    timeoutMs: env.HEXSHIELD_HEXDNS_VALIDATE_TIMEOUT_MS,
    fetchImpl,
  });
}

async function validateCredentialCapability({
  kind,
  managerUrl,
  tokenFile,
  path,
  allowHttp,
  timeoutMs,
  fetchImpl,
}) {
  let token;
  try {
    token = readCredentialToken(tokenFile);
  } catch {
    return {
      kind,
      ok: false,
      status: "failed",
      code: "token_file_not_ready",
      requestId: null,
    };
  }

  const knownSensitiveValues = [token];
  try {
    const url = capabilityUrl(managerUrl, path, { allowHttp });
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), normalizeTimeout(timeoutMs));
    let response;
    try {
      response = await fetchImpl(url.toString(), {
        method: "GET",
        headers: {
          accept: "application/json",
          authorization: `Bearer ${token}`,
        },
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timeout);
    }
    const body = await safeReadJson(response);
    const requestId = safeRequestId(response, body);
    if (!response.ok) {
      return {
        kind,
        ok: false,
        status: "failed",
        code: safeDetailCode(managerErrorCode(body) ?? `http_${response.status}`, "hexdns_capability_failed"),
        httpStatus: response.status,
        requestId,
      };
    }
    return {
      kind,
      ok: true,
      status: "ready",
      code: "ok",
      requestId,
      capabilityHint: capabilityHint(kind, body),
    };
  } catch (error) {
    return {
      kind,
      ok: false,
      status: "failed",
      code: safeDetailCode(error?.code ?? "hexdns_capability_request_failed", "hexdns_capability_request_failed"),
      requestId: null,
      error: redactSensitive(error?.message ?? "HexDNS capability check failed", { knownSensitiveValues }),
    };
  }
}

function validationMissing(kind, status) {
  return {
    kind,
    ok: false,
    status: "missing_configuration",
    code: !status.managerUrlConfigured
      ? "manager_url_missing"
      : !status.tokenFileConfigured
        ? "token_file_path_missing"
        : "token_missing",
    requestId: null,
  };
}

function inspectCredentialFile(filePath) {
  const target = normalizeAbsolutePath(filePath);
  const lstat = lstatSync(target);
  const symlink = lstat.isSymbolicLink();
  const stat = statSync(target);
  const ownerOnlyMode = (stat.mode & 0o077) === 0 && (stat.mode & 0o600) === 0o600;
  return {
    present: stat.isFile() && stat.size > 0,
    ownerOnlyMode,
    symlink,
  };
}

function validateCredentialTarget(filePath) {
  const target = normalizeAbsolutePath(filePath);
  const root = parse(target).root;
  if (target === root || dirname(target) === target) {
    throw new HexDnsCredentialSetupError(
      "hexdns_token_file_target_too_broad",
      "HexDNS credential target is too broad",
    );
  }

  const parent = dirname(target);
  if (!existsSync(parent)) {
    throw new HexDnsCredentialSetupError(
      "hexdns_token_file_parent_missing",
      "HexDNS credential target directory is missing",
    );
  }
  const parentStatus = lstatSync(parent);
  if (!parentStatus.isDirectory() || parentStatus.isSymbolicLink()) {
    throw new HexDnsCredentialSetupError(
      "hexdns_token_file_parent_invalid",
      "HexDNS credential target directory is not an allowed directory",
    );
  }

  if (existsSync(target)) {
    const targetStatus = lstatSync(target);
    if (targetStatus.isSymbolicLink()) {
      throw new HexDnsCredentialSetupError(
        "hexdns_token_file_symlink_rejected",
        "HexDNS credential target must not be a symlink",
      );
    }
    if (!targetStatus.isFile()) {
      throw new HexDnsCredentialSetupError(
        "hexdns_token_file_not_regular",
        "HexDNS credential target must be a regular file",
      );
    }
    const stat = statSync(target);
    if ((stat.mode & 0o077) !== 0) {
      throw new HexDnsCredentialSetupError(
        "hexdns_token_file_mode_rejected",
        "Existing HexDNS credential target is not owner-only",
      );
    }
  }
  return target;
}

function assertOwnerOnlyRegularFile(filePath) {
  const targetStatus = lstatSync(filePath);
  const stat = statSync(filePath);
  if (targetStatus.isSymbolicLink() || !stat.isFile() || (stat.mode & 0o077) !== 0) {
    throw new HexDnsCredentialSetupError(
      "hexdns_token_file_post_write_verification_failed",
      "HexDNS credential file verification failed",
      { statusCode: 500 },
    );
  }
}

function normalizeCredentialKind(kind) {
  const text = normalizeOptionalText(kind);
  if (text === HEXDNS_CREDENTIAL_KINDS.DNS01 || text === HEXDNS_CREDENTIAL_KINDS.APPLICATION_RECORDS) {
    return text;
  }
  throw new HexDnsCredentialSetupError(
    "hexdns_credential_kind_invalid",
    "HexDNS credential kind is invalid",
  );
}

function credentialTokenFile(kind, env) {
  const tokenFile = kind === HEXDNS_CREDENTIAL_KINDS.DNS01
    ? dns01TokenFile(env)
    : applicationRecordsTokenFile(env);
  if (!tokenFile) {
    throw new HexDnsCredentialSetupError(
      "hexdns_token_file_path_missing",
      "HexDNS credential token file path is not configured",
    );
  }
  return tokenFile;
}

function normalizeTokenInput(value) {
  const token = String(value ?? "").trim();
  if (!token) {
    throw new HexDnsCredentialSetupError(
      "hexdns_token_required",
      "HexDNS credential token is required",
    );
  }
  if (Buffer.byteLength(token, "utf8") > MAX_TOKEN_BYTES) {
    throw new HexDnsCredentialSetupError(
      "hexdns_token_too_large",
      "HexDNS credential token is too large",
    );
  }
  if (/[\s\x00-\x1f\x7f]/.test(token)) {
    throw new HexDnsCredentialSetupError(
      "hexdns_token_format_rejected",
      "HexDNS credential token format is not allowed",
    );
  }
  return token;
}

function readCredentialToken(filePath) {
  const file = inspectCredentialFile(filePath);
  if (!file.present || file.symlink || !file.ownerOnlyMode) {
    throw new HexDnsCredentialSetupError(
      "hexdns_token_file_not_ready",
      "HexDNS credential file is not ready",
    );
  }
  return normalizeTokenInput(readFileSync(normalizeAbsolutePath(filePath), "utf8"));
}

function normalizeAbsolutePath(filePath) {
  const text = normalizeOptionalText(filePath);
  if (!text || !isAbsolute(text)) {
    throw new HexDnsCredentialSetupError(
      "hexdns_token_file_path_invalid",
      "HexDNS credential token file path must be absolute",
    );
  }
  if (resolve(text) !== text) {
    throw new HexDnsCredentialSetupError(
      "hexdns_token_file_path_invalid",
      "HexDNS credential token file path must be normalized",
    );
  }
  return text;
}

function capabilityUrl(managerUrl, path, { allowHttp = false } = {}) {
  const base = normalizeOptionalText(managerUrl);
  if (!base) {
    throw new HexDnsCredentialSetupError(
      "hexdns_manager_url_missing",
      "HexDNS Manager API URL is missing",
    );
  }
  const url = new URL(path, `${base.replace(/\/+$/, "")}/`);
  if (url.username || url.password || url.searchParams.has("token") || url.searchParams.has("access_token")) {
    throw new HexDnsCredentialSetupError(
      "hexdns_manager_url_rejected",
      "HexDNS Manager API URL is not allowed",
    );
  }
  if (url.protocol !== "https:" && !(allowHttp && url.protocol === "http:")) {
    throw new HexDnsCredentialSetupError(
      "hexdns_manager_http_not_allowed",
      "HexDNS Manager API validation requires HTTPS unless lab HTTP is explicitly enabled",
    );
  }
  return url;
}

async function safeReadJson(response) {
  const contentType = response.headers?.get?.("content-type") ?? "";
  if (!contentType.toLowerCase().includes("json")) {
    return {};
  }
  try {
    return await response.json();
  } catch {
    return {};
  }
}

function safeRequestId(response, body) {
  return normalizeOptionalText(response.headers?.get?.("x-request-id")) ??
    normalizeOptionalText(body?.requestId) ??
    normalizeOptionalText(body?.request_id) ??
    normalizeOptionalText(body?.data?.requestId) ??
    null;
}

function managerErrorCode(body) {
  return normalizeOptionalText(body?.code) ??
    normalizeOptionalText(body?.error?.code) ??
    normalizeOptionalText(body?.error_code) ??
    normalizeOptionalText(body?.data?.code) ??
    null;
}

function capabilityHint(kind, body) {
  if (kind === "dns01") {
    return "DNS-01 capability endpoint accepted the configured token";
  }
  const product = normalizeOptionalText(body?.product ?? body?.data?.product);
  return product ? `application-record capability product=${product}` : "application-record capability endpoint accepted the configured token";
}

function safeDetailCode(value, fallback) {
  const text = String(value ?? fallback).trim();
  const normalized = text
    .toLowerCase()
    .replaceAll(/[^a-z0-9._:-]+/g, "_")
    .replaceAll(/^_+|_+$/g, "")
    .slice(0, 96);
  return normalized || fallback;
}

function redactedFlatDetails(details = {}) {
  return Object.fromEntries(
    Object.entries(details).map(([key, value]) => [
      key,
      typeof value === "string" ? redactSensitive(value) : value,
    ]),
  );
}

function normalizeTimeout(value) {
  const number = Number(value ?? DEFAULT_VALIDATE_TIMEOUT_MS);
  return Number.isInteger(number) && number >= 500 && number <= 30_000
    ? number
    : DEFAULT_VALIDATE_TIMEOUT_MS;
}

function dns01ManagerUrl(env) {
  return normalizeOptionalText(env.HEXSHIELD_HEXDNS_DNS01_MANAGER_URL);
}

function dns01TokenFile(env) {
  return normalizeOptionalText(env.HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE);
}

function applicationRecordsManagerUrl(env) {
  return normalizeOptionalText(
    env.HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL ??
      env.HEXDNS_MANAGER_API_URL ??
      env.HEXSHIELD_HEXDNS_DNS01_MANAGER_URL,
  );
}

function applicationRecordsTokenFile(env) {
  return normalizeOptionalText(env.HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE);
}

function withTrailingDot(value) {
  const text = String(value ?? "").trim();
  return text.endsWith(".") ? text : `${text}.`;
}

function envFlag(env = {}, name) {
  return ["true", "1", "yes", "on"].includes(String(env[name] ?? "").trim().toLowerCase());
}

function normalizeOptionalText(value) {
  if (typeof value !== "string") {
    return null;
  }
  const text = value.trim();
  return text ? text : null;
}
