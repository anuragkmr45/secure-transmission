import { X509Certificate } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import { basename, resolve } from "node:path";

import { REDACTED, redactObject, redactSensitive } from "../logging/redaction.js";

export const CERTIFICATE_MATERIAL_INSPECT_MODE = "certificate-material-inspect";
export const DEFAULT_RENEW_AT_LIFETIME_PERCENT = 70;
export const DEFAULT_RENEW_BEFORE_DAYS = 30;
export const DEFAULT_NEAR_EXPIRY_DAYS = 14;

const DAY_MS = 24 * 60 * 60 * 1000;
const PRIVATE_KEY_PEM_PATTERN = new RegExp("-----BEGIN [A-Z ]*" + "PRIVATE KEY-----");

export class CertificateMaterialError extends Error {
  constructor({
    code = "certificate_material_error",
    message = "certificate material inspection failed",
    details = {},
  } = {}) {
    super(redactSensitive(message));
    this.name = "CertificateMaterialError";
    this.code = code;
    this.details = redactObject(details);
  }

  toJSON() {
    return redactObject({
      name: this.name,
      code: this.code,
      message: this.message,
      details: this.details,
    });
  }
}

export function inspectCertificateMaterial(input = {}) {
  const request = normalizeInspectRequest(input);
  const certificateFile = inspectPublicMaterialFile(request.certificateFile, "certificate");
  const chainFile = request.chainFile
    ? inspectPublicMaterialFile(request.chainFile, "certificate_chain")
    : null;
  const trustBundleFile = inspectPublicMaterialFile(request.trustBundleFile, "trust_bundle");
  const keyStatus = inspectPrivateKeyFile(request.privateKeyFile, {
    expectedOwnerUid: request.expectedPrivateKeyOwnerUid,
  });
  const certificate = inspectCertificateMetadata(request, certificateFile);
  const renewal = calculateRenewalMetadata({
    notBefore: certificate.notBefore,
    notAfter: certificate.notAfter,
    now: request.now,
    renewAtLifetimePercent: request.renewAtLifetimePercent,
    renewBeforeDays: request.renewBeforeDays,
    nearExpiryDays: request.nearExpiryDays,
  });
  const revocation = evaluateRevocationStatus({
    identity: request.identity,
    serialNumber: request.serialNumber ?? certificate.serialNumber,
    fingerprint: request.fingerprint ?? certificate.fingerprint256,
    denylist: request.denylist,
  });
  const issues = [
    ...certificateFile.issues,
    ...(chainFile?.issues ?? []),
    ...trustBundleFile.issues,
    ...keyStatus.issues,
    ...certificate.issues,
    ...renewal.issues,
    ...revocation.issues,
  ];
  const ok = issues.length === 0
    && keyStatus.safe === true
    && certificate.valid === true
    && renewal.expired === false
    && revocation.blocked === false;

  return redactObject({
    ok,
    mode: CERTIFICATE_MATERIAL_INSPECT_MODE,
    identity: request.identity,
    files: {
      certificate: summarizePublicFile(certificateFile),
      chain: chainFile ? summarizePublicFile(chainFile) : null,
      trustBundle: summarizePublicFile(trustBundleFile),
      keyStatus: summarizePrivateKeyStatus(keyStatus),
    },
    certificate: {
      source: certificate.source,
      parseable: certificate.parseable,
      subject: certificate.subject,
      issuer: certificate.issuer,
      serialNumber: certificate.serialNumber,
      fingerprint256: certificate.fingerprint256,
      notBefore: certificate.notBefore,
      notAfter: certificate.notAfter,
    },
    renewal,
    revocation,
    security: {
      privateKeyMaterialRead: false,
      privateKeyOutputRedacted: true,
      broadRotationRequiredForDenylistHit: false,
    },
    issues,
  });
}

export function calculateRenewalMetadata(input = {}) {
  const notBefore = parseDate(input.notBefore, "notBefore");
  const notAfter = parseDate(input.notAfter, "notAfter");
  const now = parseDate(input.now ?? new Date(), "now");
  const renewAtLifetimePercent = parsePercent(
    input.renewAtLifetimePercent ?? DEFAULT_RENEW_AT_LIFETIME_PERCENT,
  );
  const renewBeforeDays = parseNonNegativeNumber(input.renewBeforeDays ?? DEFAULT_RENEW_BEFORE_DAYS, "renewBeforeDays");
  const nearExpiryDays = parseNonNegativeNumber(input.nearExpiryDays ?? DEFAULT_NEAR_EXPIRY_DAYS, "nearExpiryDays");

  if (notAfter.getTime() <= notBefore.getTime()) {
    throw new CertificateMaterialError({
      code: "certificate_expiry_window_invalid",
      message: "certificate notAfter must be later than notBefore",
      details: {
        notBefore: notBefore.toISOString(),
        notAfter: notAfter.toISOString(),
      },
    });
  }

  const lifetimeMs = notAfter.getTime() - notBefore.getTime();
  const consumedMs = Math.max(0, now.getTime() - notBefore.getTime());
  const consumedPercent = Math.min(100, Math.round((consumedMs / lifetimeMs) * 10000) / 100);
  const lifetimeThresholdAt = new Date(
    notBefore.getTime() + lifetimeMs * (renewAtLifetimePercent / 100),
  );
  const dayThresholdAt = new Date(notAfter.getTime() - renewBeforeDays * DAY_MS);
  const renewalDueAt = earlierDate(lifetimeThresholdAt, dayThresholdAt);
  const nearExpiryAt = new Date(notAfter.getTime() - nearExpiryDays * DAY_MS);
  const expired = now.getTime() >= notAfter.getTime();
  const renewalDue = now.getTime() >= renewalDueAt.getTime();
  const nearExpiry = now.getTime() >= nearExpiryAt.getTime() && !expired;
  const health = expired
    ? "expired"
    : nearExpiry
      ? "near_expiry"
      : renewalDue
        ? "renewal_due"
        : "healthy";

  return {
    health,
    expired,
    renewalDue,
    shouldRenew: expired || renewalDue || nearExpiry,
    now: now.toISOString(),
    notBefore: notBefore.toISOString(),
    notAfter: notAfter.toISOString(),
    lifetimeDays: Math.round((lifetimeMs / DAY_MS) * 100) / 100,
    consumedPercent,
    renewalDueAt: renewalDueAt.toISOString(),
    lifetimeThresholdAt: lifetimeThresholdAt.toISOString(),
    dayThresholdAt: dayThresholdAt.toISOString(),
    policy: {
      renewAtLifetimePercent,
      renewBeforeDays,
      nearExpiryDays,
      selectedThreshold: renewalDueAt.getTime() === lifetimeThresholdAt.getTime()
        ? "lifetime_percent"
        : "days_before_expiry",
    },
    issues: expired
      ? [{
        code: "certificate_expired",
        message: "certificate is expired",
      }]
      : [],
  };
}

export function evaluateRevocationStatus(input = {}) {
  const identity = normalizeOptionalString(input.identity);
  const serialNumber = normalizeOptionalString(input.serialNumber);
  const fingerprint = normalizeOptionalString(input.fingerprint);
  const entries = normalizeDenylist(input.denylist);
  const matched = entries.find((entry) => {
    if (entry.type === "identity") {
      return identity && entry.value === identity;
    }

    if (entry.type === "serial") {
      return serialNumber && normalizeComparable(entry.value) === normalizeComparable(serialNumber);
    }

    if (entry.type === "fingerprint") {
      return fingerprint && normalizeComparable(entry.value) === normalizeComparable(fingerprint);
    }

    return false;
  });

  return {
    blocked: Boolean(matched),
    broadRotationRequired: false,
    matched: matched
      ? {
        type: matched.type,
        valueHash: stablePublicIdentifier(matched.value),
        reason: matched.reason,
        addedAt: matched.addedAt,
      }
      : null,
    checked: {
      identity: Boolean(identity),
      serialNumber: Boolean(serialNumber),
      fingerprint: Boolean(fingerprint),
      entries: entries.length,
    },
    issues: matched
      ? [{
        code: "certificate_denylisted",
        message: "certificate identity or identifier is denylisted",
        matchType: matched.type,
      }]
      : [],
  };
}

export function loadDenylistFile(filePath) {
  if (!filePath) {
    return [];
  }

  let parsed;
  try {
    parsed = JSON.parse(readFileSync(filePath, "utf8"));
  } catch (error) {
    throw new CertificateMaterialError({
      code: "certificate_denylist_read_failed",
      message: "could not read certificate denylist JSON",
      details: {
        file: basename(String(filePath)),
        error: error.message,
      },
    });
  }

  return normalizeDenylist(parsed);
}

function normalizeInspectRequest(input) {
  const certificateFile = requirePath(input.certificateFile, "certificateFile");
  const privateKeyFile = requirePath(input.privateKeyFile, "privateKeyFile");
  const trustBundleFile = requirePath(input.trustBundleFile, "trustBundleFile");
  const identity = normalizeOptionalString(input.identity);

  if (!identity) {
    throw new CertificateMaterialError({
      code: "certificate_identity_required",
      message: "certificate identity is required for material inspection",
      details: {
        field: "identity",
      },
    });
  }

  return {
    certificateFile,
    privateKeyFile,
    trustBundleFile,
    chainFile: input.chainFile ? requirePath(input.chainFile, "chainFile") : null,
    identity,
    serialNumber: normalizeOptionalString(input.serialNumber),
    fingerprint: normalizeOptionalString(input.fingerprint),
    notBefore: input.notBefore,
    notAfter: input.notAfter,
    now: input.now,
    denylist: normalizeDenylist(input.denylist ?? []),
    renewAtLifetimePercent: input.renewAtLifetimePercent ?? DEFAULT_RENEW_AT_LIFETIME_PERCENT,
    renewBeforeDays: input.renewBeforeDays ?? DEFAULT_RENEW_BEFORE_DAYS,
    nearExpiryDays: input.nearExpiryDays ?? DEFAULT_NEAR_EXPIRY_DAYS,
    expectedPrivateKeyOwnerUid: normalizeOptionalUid(input.expectedPrivateKeyOwnerUid, "expectedPrivateKeyOwnerUid"),
  };
}

function requirePath(value, field) {
  if (!value || typeof value !== "string") {
    throw new CertificateMaterialError({
      code: "certificate_material_path_required",
      message: `missing required ${field}`,
      details: {
        field,
      },
    });
  }

  return resolve(value);
}

function inspectPublicMaterialFile(filePath, role) {
  const details = inspectFile(filePath, role);
  const issues = [...details.issues];

  if (details.exists && details.file && details.groupOrWorldWritable) {
    issues.push({
      code: "certificate_public_material_writable_by_group_or_world",
      message: `${role} must not be writable by group or world`,
      role,
    });
  }

  if (details.exists && details.file) {
    const content = readTextFile(filePath, role);
    if (PRIVATE_KEY_PEM_PATTERN.test(content)) {
      issues.push({
        code: "certificate_public_material_contains_private_key",
        message: `${role} must not contain private key material`,
        role,
      });
    }
  }

  return {
    ...details,
    issues,
    safe: issues.length === 0,
  };
}

function inspectPrivateKeyFile(filePath, { expectedOwnerUid = null } = {}) {
  const details = inspectFile(filePath, "private_key", { expectedOwnerUid });
  const issues = [...details.issues];

  if (details.exists && details.file && !details.ownerReadable) {
    issues.push({
      code: "certificate_private_key_not_owner_readable",
      message: "private key file must be readable by the owner",
    });
  }

  if (details.exists && details.file && details.groupOrWorldReadable) {
    issues.push({
      code: "certificate_private_key_group_or_world_readable",
      message: "private key file must not be readable by group or world",
    });
  }

  if (details.exists && details.file && details.groupOrWorldWritable) {
    issues.push({
      code: "certificate_private_key_group_or_world_writable",
      message: "private key file must not be writable by group or world",
    });
  }

  if (details.exists && details.file && Number.isInteger(expectedOwnerUid) && details.ownerUidValid === false) {
    issues.push({
      code: "certificate_private_key_owner_invalid",
      message: "private key file owner must match the expected runtime owner",
    });
  }

  return {
    ...details,
    issues,
    safe: issues.length === 0,
    materialRead: false,
  };
}

function inspectFile(filePath, role, { expectedOwnerUid = null } = {}) {
  let stats;
  try {
    stats = lstatSync(filePath);
  } catch (error) {
    return {
      role,
      path: filePath,
      displayName: basename(filePath),
      exists: false,
      file: false,
      sizeBytes: 0,
      mode: null,
      ownerReadable: false,
      groupOrWorldReadable: false,
      groupOrWorldWritable: false,
      symbolicLink: false,
      ownerUidValid: null,
      issues: [{
        code: "certificate_material_file_missing",
        message: `${role} file is missing or cannot be inspected`,
        role,
        error: redactSensitive(error.message),
      }],
    };
  }

  const mode = stats.mode & 0o777;
  const symbolicLink = stats.isSymbolicLink();
  const file = stats.isFile();
  const issues = [];

  if (symbolicLink) {
    issues.push({
      code: "certificate_material_symlink_forbidden",
      message: `${role} must not be a symbolic link`,
      role,
    });
  }

  if (!file) {
    issues.push({
      code: "certificate_material_not_file",
      message: `${role} must be a regular file`,
      role,
    });
  }

  if (stats.size <= 0) {
    issues.push({
      code: "certificate_material_file_empty",
      message: `${role} file must not be empty`,
      role,
    });
  }

  return {
    role,
    path: filePath,
    displayName: basename(filePath),
    exists: true,
    file,
    sizeBytes: stats.size,
    mode: formatMode(mode),
    ownerReadable: Boolean(mode & 0o400),
    groupOrWorldReadable: Boolean(mode & 0o044),
    groupOrWorldWritable: Boolean(mode & 0o022),
    symbolicLink,
    ownerUidValid: Number.isInteger(expectedOwnerUid) ? stats.uid === expectedOwnerUid : null,
    issues,
  };
}

function readTextFile(filePath, role) {
  try {
    return readFileSync(filePath, "utf8");
  } catch (error) {
    throw new CertificateMaterialError({
      code: "certificate_material_read_failed",
      message: `could not read ${role} file`,
      details: {
        file: basename(filePath),
        error: error.message,
      },
    });
  }
}

function inspectCertificateMetadata(request, certificateFile) {
  const issues = [];
  let parsed = null;

  if (certificateFile.exists && certificateFile.file && certificateFile.sizeBytes > 0) {
    const content = readTextFile(request.certificateFile, "certificate");
    try {
      const certificate = new X509Certificate(content);
      parsed = {
        source: "x509",
        parseable: true,
        subject: certificate.subject,
        issuer: certificate.issuer,
        serialNumber: certificate.serialNumber,
        fingerprint256: certificate.fingerprint256,
        notBefore: new Date(certificate.validFrom).toISOString(),
        notAfter: new Date(certificate.validTo).toISOString(),
      };
    } catch {
      parsed = {
        source: "provided_metadata",
        parseable: false,
        subject: null,
        issuer: null,
        serialNumber: null,
        fingerprint256: null,
        notBefore: null,
        notAfter: null,
      };
    }
  }

  const notBefore = request.notBefore
    ? parseDate(request.notBefore, "notBefore").toISOString()
    : parsed?.notBefore;
  const notAfter = request.notAfter
    ? parseDate(request.notAfter, "notAfter").toISOString()
    : parsed?.notAfter;

  if (!notBefore || !notAfter) {
    issues.push({
      code: "certificate_expiry_metadata_missing",
      message: "certificate expiry metadata is required when the certificate cannot be parsed",
    });
  }

  return {
    source: parsed?.parseable ? "x509" : "provided_metadata",
    parseable: parsed?.parseable === true,
    subject: parsed?.subject ?? null,
    issuer: parsed?.issuer ?? null,
    serialNumber: request.serialNumber ?? parsed?.serialNumber ?? null,
    fingerprint256: request.fingerprint ?? parsed?.fingerprint256 ?? null,
    notBefore,
    notAfter,
    valid: issues.length === 0,
    issues,
  };
}

function summarizePublicFile(details) {
  return {
    present: details.exists,
    displayName: details.displayName,
    mode: details.mode,
    sizeBytes: details.sizeBytes,
    symbolicLink: details.symbolicLink,
    groupOrWorldWritable: details.groupOrWorldWritable,
    safe: details.safe,
  };
}

function summarizePrivateKeyStatus(details) {
  return {
    present: details.exists,
    path: REDACTED,
    mode: details.mode,
    ownerReadable: details.ownerReadable,
    ownerUidValid: details.ownerUidValid,
    symbolicLink: details.symbolicLink,
    groupOrWorldReadable: details.groupOrWorldReadable,
    groupOrWorldWritable: details.groupOrWorldWritable,
    safe: details.safe,
    materialRead: false,
  };
}

function normalizeOptionalUid(value, field) {
  if (value === null || value === undefined || value === "") {
    return null;
  }
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 0) {
    throw new CertificateMaterialError({
      code: "certificate_material_owner_uid_invalid",
      message: `${field} must be a non-negative integer`,
      details: { field },
    });
  }
  return parsed;
}

function normalizeDenylist(value) {
  const entries = Array.isArray(value) ? value : value?.entries;
  if (!entries) {
    return [];
  }

  if (!Array.isArray(entries)) {
    throw new CertificateMaterialError({
      code: "certificate_denylist_invalid",
      message: "certificate denylist must be an array or object with entries array",
    });
  }

  return entries
    .map(normalizeDenylistEntry)
    .filter(Boolean);
}

function normalizeDenylistEntry(entry) {
  if (!entry || typeof entry !== "object") {
    return null;
  }

  const type = entry.type
    ?? (entry.identity ? "identity" : entry.serialNumber || entry.serial ? "serial" : entry.fingerprint ? "fingerprint" : null);
  const rawValue = entry.value ?? entry.identity ?? entry.serialNumber ?? entry.serial ?? entry.fingerprint;
  const value = normalizeOptionalString(rawValue);

  if (!type || !value) {
    return null;
  }

  const normalizedType = type === "serialNumber" ? "serial" : String(type);
  if (!["identity", "serial", "fingerprint"].includes(normalizedType)) {
    return null;
  }

  return {
    type: normalizedType,
    value,
    reason: normalizeOptionalString(entry.reason) ?? "denylisted",
    addedAt: normalizeOptionalString(entry.addedAt),
  };
}

function parseDate(value, field) {
  if (value === null || value === undefined || value === "") {
    throw new CertificateMaterialError({
      code: "certificate_date_required",
      message: `${field} is required`,
      details: {
        field,
      },
    });
  }

  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new CertificateMaterialError({
      code: "certificate_date_invalid",
      message: `${field} must be a valid date`,
      details: {
        field,
      },
    });
  }

  return date;
}

function parsePercent(value) {
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0 || parsed >= 100) {
    throw new CertificateMaterialError({
      code: "certificate_renewal_policy_invalid",
      message: "renewAtLifetimePercent must be greater than 0 and less than 100",
      details: {
        field: "renewAtLifetimePercent",
      },
    });
  }

  return parsed;
}

function parseNonNegativeNumber(value, field) {
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed < 0) {
    throw new CertificateMaterialError({
      code: "certificate_renewal_policy_invalid",
      message: `${field} must be a non-negative number`,
      details: {
        field,
      },
    });
  }

  return parsed;
}

function earlierDate(left, right) {
  return left.getTime() <= right.getTime() ? left : right;
}

function normalizeOptionalString(value) {
  if (value === null || value === undefined) {
    return null;
  }

  const text = String(value).trim();
  return text.length > 0 ? text : null;
}

function normalizeComparable(value) {
  return String(value).replace(/[^a-z0-9]/gi, "").toLowerCase();
}

function stablePublicIdentifier(value) {
  const text = String(value);
  if (text.length <= 8) {
    return `${text.length}:short`;
  }

  return `${text.slice(0, 4)}...${text.slice(-4)}:${text.length}`;
}

function formatMode(mode) {
  return `0${mode.toString(8).padStart(3, "0")}`;
}
