import { createHash, timingSafeEqual } from "node:crypto";
import { lstatSync, readFileSync, realpathSync, statSync } from "node:fs";
import { isAbsolute } from "node:path";

const READER_SCOPE = "secure-transmission:snapshot:read";
const FINGERPRINT_PATTERN = /^[0-9a-f]{64}$/;

export async function provisionConfiguredSnapshotReader(pool, env = process.env, { now = () => new Date() } = {}) {
  if (env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_ENABLED !== "true") return null;
  const readerId = requiredReaderIdentifier(env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_READER_ID);
  const token = readReaderToken(env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_READER_TOKEN_FILE);
  const certificateSha256 = String(env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_READER_CERT_SHA256 ?? "").trim().toLowerCase();
  if (!FINGERPRINT_PATTERN.test(certificateSha256)) {
    throw readerConfigError("SNAPSHOT_READER_CERTIFICATE_INVALID", "snapshot reader certificate SHA-256 fingerprint is required");
  }
  const expiresAt = new Date(env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_READER_EXPIRES_AT ?? "");
  if (!Number.isFinite(expiresAt.getTime()) || expiresAt.getTime() <= now().getTime()) {
    throw readerConfigError("SNAPSHOT_READER_EXPIRY_INVALID", "snapshot reader expiry must be a future timestamp");
  }
  const allowedSites = requiredCsv(env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_READER_SITES, "snapshot reader sites");
  const allowedEnvironments = requiredCsv(env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_READER_ENVIRONMENTS, "snapshot reader environments");
  const allowedApplicationIds = requiredCsv(env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_READER_APPLICATION_IDS, "snapshot reader application IDs");
  const allowedTenants = requiredCsv(env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_READER_TENANTS, "snapshot reader tenants");
  if (allowedApplicationIds.some((id) => !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id))) {
    throw readerConfigError("SNAPSHOT_READER_APPLICATION_RESTRICTION_INVALID", "snapshot reader application restrictions must be UUIDs");
  }
  const tokenSha256 = createHash("sha256").update(token, "utf8").digest("hex");
  const result = await pool.query(
    `INSERT INTO secure_transmission_snapshot_readers (
       reader_id, token_sha256, client_certificate_sha256, scopes,
       allowed_sites, allowed_environments, allowed_application_ids, allowed_tenants, expires_at
     ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
     ON CONFLICT (reader_id) DO UPDATE
     SET token_sha256 = EXCLUDED.token_sha256,
         client_certificate_sha256 = EXCLUDED.client_certificate_sha256,
         scopes = EXCLUDED.scopes,
         allowed_sites = EXCLUDED.allowed_sites,
         allowed_environments = EXCLUDED.allowed_environments,
         allowed_application_ids = EXCLUDED.allowed_application_ids,
         allowed_tenants = EXCLUDED.allowed_tenants,
         expires_at = EXCLUDED.expires_at,
         updated_at = now()
     WHERE secure_transmission_snapshot_readers.revoked_at IS NULL
     RETURNING reader_id`,
    [readerId, tokenSha256, certificateSha256, [READER_SCOPE], allowedSites, allowedEnvironments, allowedApplicationIds,
      allowedTenants, expiresAt.toISOString()],
  );
  if (result.rowCount !== 1) {
    throw readerConfigError("SNAPSHOT_READER_REVOKED", "revoked snapshot reader identity cannot be reprovisioned");
  }
  await auditReaderAttempt(pool, { requestId: `provision-${readerId}`, readerId, outcome: "configured", code: "SNAPSHOT_READER_CONFIGURED" });
  return { readerId, certificateSha256, allowedSites, allowedEnvironments, allowedApplicationIds, allowedTenants, expiresAt: expiresAt.toISOString() };
}

export async function authenticateSnapshotReader(pool, request, env = process.env, { now = () => new Date() } = {}) {
  const requestId = safeRequestId(request.headers["x-request-id"]);
  const transport = snapshotTransportIdentity(request, env);
  if (!transport.ok) {
    await auditReaderAttempt(pool, { requestId, outcome: "denied", code: transport.code });
    return providerError(transport.statusCode, transport.code, transport.message, requestId, false);
  }
  const token = bearerToken(request.headers.authorization);
  if (!token) {
    await auditReaderAttempt(pool, { requestId, outcome: "denied", code: "UNAUTHENTICATED" });
    return providerError(401, "UNAUTHENTICATED", "snapshot reader bearer credential is required", requestId, false);
  }
  const digest = createHash("sha256").update(token, "utf8").digest("hex");
  const result = await pool.query(
    `SELECT reader_id, token_sha256, client_certificate_sha256, scopes,
            allowed_sites, allowed_environments, allowed_application_ids, allowed_tenants,
            expires_at, revoked_at
     FROM secure_transmission_snapshot_readers
     WHERE token_sha256 = $1`,
    [digest],
  );
  const reader = result.rows[0];
  if (!reader || !constantHexEqual(reader.token_sha256, digest)) {
    await auditReaderAttempt(pool, { requestId, outcome: "denied", code: "UNAUTHENTICATED" });
    return providerError(401, "UNAUTHENTICATED", "snapshot reader identity is invalid", requestId, false);
  }
  if (reader.revoked_at || Date.parse(reader.expires_at) <= now().getTime()) {
    await auditReaderAttempt(pool, { requestId, readerId: reader.reader_id, outcome: "denied", code: "READER_EXPIRED_OR_REVOKED" });
    return providerError(403, "READER_EXPIRED_OR_REVOKED", "snapshot reader identity is expired or revoked", requestId, false);
  }
  if (!Array.isArray(reader.scopes) || !reader.scopes.includes(READER_SCOPE)) {
    await auditReaderAttempt(pool, { requestId, readerId: reader.reader_id, outcome: "denied", code: "READER_SCOPE_DENIED" });
    return providerError(403, "READER_SCOPE_DENIED", "snapshot reader scope is not authorized", requestId, false);
  }
  if (!constantHexEqual(reader.client_certificate_sha256, transport.certificateSha256)) {
    await auditReaderAttempt(pool, { requestId, readerId: reader.reader_id, outcome: "denied", code: "READER_CERTIFICATE_MISMATCH" });
    return providerError(403, "READER_CERTIFICATE_MISMATCH", "snapshot reader certificate binding does not match", requestId, false);
  }
  const restrictions = normalizeRestrictions(reader);
  if (!restrictions.ok) {
    await auditReaderAttempt(pool, { requestId, readerId: reader.reader_id, outcome: "denied", code: "READER_RESTRICTIONS_INVALID" });
    return providerError(403, "READER_RESTRICTIONS_INVALID", "snapshot reader restrictions are invalid", requestId, false);
  }
  await pool.query(
    `UPDATE secure_transmission_snapshot_readers
     SET last_used_at = now(), updated_at = updated_at
     WHERE reader_id = $1`,
    [reader.reader_id],
  );
  await auditReaderAttempt(pool, { requestId, readerId: reader.reader_id, outcome: "allowed", code: "SNAPSHOT_READ_ALLOWED" });
  return {
    ok: true,
    requestId,
    reader: {
      readerId: reader.reader_id,
      allowedSites: restrictions.allowedSites,
      allowedEnvironments: restrictions.allowedEnvironments,
      allowedApplicationIds: restrictions.allowedApplicationIds,
      allowedTenants: restrictions.allowedTenants,
    },
  };
}

export function validateSnapshotRequest(request, requestUrl, env = process.env) {
  const requestId = safeRequestId(request.headers["x-request-id"]);
  if (request.headers.accept !== "application/json") {
    return providerError(400, "INVALID_REQUEST", "Accept must be application/json", requestId, false);
  }
  if (request.headers["x-secure-transmission-source"] !== "hexshield") {
    return providerError(400, "INVALID_REQUEST", "snapshot source header must be hexshield", requestId, false);
  }
  const allowedQuery = new Set(["after_generation", "schema_version"]);
  if ([...requestUrl.searchParams.keys()].some((key) => !allowedQuery.has(key))) {
    return providerError(400, "INVALID_REQUEST", "snapshot query contains unsupported fields", requestId, false);
  }
  const schemaText = requestUrl.searchParams.get("schema_version");
  if (schemaText !== "1" && schemaText !== "2") {
    return providerError(400, "INVALID_REQUEST", "schema_version must be 1 or explicitly approved 2", requestId, false);
  }
  if (schemaText === "2" && env.HEXSHIELD_SECURE_TRANSMISSION_V2_SECURITY_APPROVED !== "true") {
    return providerError(409, "SCHEMA_VERSION_PENDING_APPROVAL", "snapshot schema v2 is not approved for this deployment", requestId, false);
  }
  const cursorText = requestUrl.searchParams.get("after_generation");
  if (!/^(0|[1-9][0-9]*)$/.test(cursorText ?? "")) {
    return providerError(400, "INVALID_REQUEST", "after_generation must be a safe non-negative integer", requestId, false);
  }
  const afterGeneration = Number(cursorText);
  if (!Number.isSafeInteger(afterGeneration)) {
    return providerError(400, "INVALID_REQUEST", "after_generation must be a safe non-negative integer", requestId, false);
  }
  if (request.headers["x-secure-transmission-after-generation"] !== cursorText) {
    return providerError(400, "INVALID_REQUEST", "snapshot cursor header must match after_generation", requestId, false);
  }
  return { ok: true, requestId, afterGeneration, schemaVersion: Number(schemaText) };
}

export function providerError(statusCode, code, message, requestId, retryable) {
  return { ok: false, statusCode, body: { code, message, requestId: safeRequestId(requestId), retryable } };
}

function snapshotTransportIdentity(request, env) {
  if (request.socket?.encrypted === true && request.socket?.authorized === true && typeof request.socket.getPeerCertificate === "function") {
    const peer = request.socket.getPeerCertificate();
    const fingerprint = String(peer?.fingerprint256 ?? "").replaceAll(":", "").toLowerCase();
    if (FINGERPRINT_PATTERN.test(fingerprint)) {
      return { ok: true, certificateSha256: fingerprint };
    }
  }
  if (env.HEXSHIELD_SECURE_TRANSMISSION_MTLS_PROXY_CERT_HEADER_ENABLED === "true") {
    const trusted = new Set(String(env.HEXSHIELD_SECURE_TRANSMISSION_MTLS_PROXY_IPS ?? "")
      .split(",").map((item) => item.trim()).filter(Boolean));
    const remote = String(request.socket?.remoteAddress ?? "");
    const fingerprint = String(request.headers["x-client-certificate-sha256"] ?? "").trim().toLowerCase();
    if (trusted.has(remote) && request.headers["x-forwarded-proto"] === "https" && FINGERPRINT_PATTERN.test(fingerprint)) {
      return { ok: true, certificateSha256: fingerprint };
    }
  }
  return { ok: false, statusCode: 403, code: "MTLS_IDENTITY_REQUIRED", message: "verified snapshot reader mTLS identity is required" };
}

function normalizeRestrictions(reader) {
  const allowedSites = normalizeTextArray(reader.allowed_sites);
  const allowedEnvironments = normalizeTextArray(reader.allowed_environments);
  const allowedApplicationIds = normalizeTextArray(reader.allowed_application_ids);
  const allowedTenants = normalizeTextArray(reader.allowed_tenants);
  if (allowedSites.length === 0 || allowedEnvironments.length === 0 || allowedApplicationIds.length === 0 || allowedTenants.length === 0) {
    return { ok: false };
  }
  return { ok: true, allowedSites, allowedEnvironments, allowedApplicationIds, allowedTenants };
}

function normalizeTextArray(value) {
  return Array.isArray(value) ? [...new Set(value.map(String).map((item) => item.trim()).filter(Boolean))].sort() : [];
}

function bearerToken(value) {
  if (typeof value !== "string") return null;
  const match = value.match(/^Bearer ([\x21-\x7e]{16,4096})$/);
  return match?.[1] ?? null;
}

function constantHexEqual(left, right) {
  if (!FINGERPRINT_PATTERN.test(String(left)) || !FINGERPRINT_PATTERN.test(String(right))) return false;
  return timingSafeEqual(Buffer.from(left, "hex"), Buffer.from(right, "hex"));
}

function safeRequestId(value) {
  const normalized = String(value ?? "").trim();
  return /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(normalized) ? normalized : "snapshot-request";
}

async function auditReaderAttempt(pool, { requestId, readerId = null, outcome, code }) {
  await pool.query(
    `INSERT INTO audit_events (action, actor, correlation_id, details)
     VALUES ('secure_transmission.snapshot.read', $1, $2, $3)`,
    [readerId ?? "unresolved-machine-reader", requestId, { outcome, code, credential_logged: false, certificate_logged: false }],
  );
}

function readReaderToken(path) {
  if (!path || !isAbsolute(path)) {
    throw readerConfigError("SNAPSHOT_READER_TOKEN_FILE_INVALID", "snapshot reader token requires an absolute protected file path");
  }
  const link = lstatSync(path);
  if (link.isSymbolicLink()) {
    throw readerConfigError("SNAPSHOT_READER_TOKEN_SYMLINK_FORBIDDEN", "snapshot reader token file must not be a symbolic link");
  }
  const realPath = realpathSync(path);
  const status = statSync(realPath);
  if (!status.isFile() || (process.platform !== "win32" && (status.mode & 0o077) !== 0)) {
    throw readerConfigError("SNAPSHOT_READER_TOKEN_FILE_INVALID", "snapshot reader token must be an owner-only regular file");
  }
  if (typeof process.getuid === "function" && status.uid !== process.getuid()) {
    throw readerConfigError("SNAPSHOT_READER_TOKEN_OWNER_INVALID", "snapshot reader token file must be owned by the service user");
  }
  const token = readFileSync(realPath, "utf8").trim();
  if (!/^[\x21-\x7e]{16,4096}$/.test(token)) {
    throw readerConfigError("SNAPSHOT_READER_TOKEN_INVALID", "snapshot reader token file content is invalid");
  }
  return token;
}

function requiredReaderIdentifier(value) {
  const normalized = String(value ?? "").trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/.test(normalized)) {
    throw readerConfigError("SNAPSHOT_READER_ID_INVALID", "snapshot reader ID is invalid");
  }
  return normalized;
}

function requiredCsv(value, label) {
  const values = [...new Set(String(value ?? "").split(",").map((item) => item.trim()).filter(Boolean))].sort();
  if (values.length === 0) throw readerConfigError("SNAPSHOT_READER_RESTRICTIONS_REQUIRED", `${label} are required`);
  return values;
}

function readerConfigError(code, message) {
  return Object.assign(new Error(message), { code });
}
