import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { basename } from "node:path";

import { redactObject, redactSensitive } from "../logging/redaction.js";
import { BRAND, commandText } from "../brand/identity.js";

export const DEVICE_ONBOARDING_MODE = "device-onboarding-plan";
export const DEVICE_REVOCATION_MODE = "device-targeted-revocation";
export const DEVICE_ACCESS_CHECK_MODE = "device-access-check";
export const DEFAULT_DEVICE_PROFILE = "device-mtls";
export const DEFAULT_DEVICE_CERT_TTL_DAYS = 90;
export const DEFAULT_DEVICE_TRUST_DOMAIN = BRAND.localDomain;

const DNS_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const DEVICE_ID_PATTERN = /^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?$/;
const PROFILE_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;

export class DeviceOnboardingError extends Error {
  constructor({
    code = "device_onboarding_error",
    message = "device onboarding failed",
    details = {},
  } = {}) {
    super(redactSensitive(message));
    this.name = "DeviceOnboardingError";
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

export function normalizeDeviceIdentity(input = {}) {
  const deviceId = normalizeDeviceId(input.deviceId);
  const fleet = normalizeDnsLabel(input.fleet ?? input.fleetId, "fleet");
  const site = normalizeDnsLabel(input.site ?? input.siteId, "site");
  const dnsZone = normalizeDnsName(input.dnsZone, "dnsZone");
  const trustDomain = normalizeDnsName(
    input.trustDomain ?? DEFAULT_DEVICE_TRUST_DOMAIN,
    "trustDomain",
  );
  const profile = normalizeProfile(input.profile ?? DEFAULT_DEVICE_PROFILE);
  const x509CommonName = `device:${site}:${fleet}:${deviceId}`;
  const dnsSan = `${deviceId}.${fleet}.devices.${dnsZone}`;
  const spiffeId = `spiffe://${trustDomain}/device/${site}/${fleet}/${deviceId}`;
  const subjectId = `device:${site}:${fleet}:${deviceId}`;

  return {
    kind: "device",
    deviceId,
    fleet,
    site,
    profile,
    trustDomain,
    dnsZone,
    x509Subject: `CN=${x509CommonName}`,
    x509CommonName,
    san: {
      dns: [dnsSan],
      uri: [spiffeId],
    },
    authorizationClaims: {
      subjectId,
      deviceId,
      fleet,
      site,
      profile,
      role: "device",
    },
  };
}

export function createDeviceEnrollmentPlan(input = {}) {
  const identity = normalizeDeviceIdentity(input);
  const certTtlDays = normalizePositiveInteger(
    input.certTtlDays ?? DEFAULT_DEVICE_CERT_TTL_DAYS,
    "certTtlDays",
    { max: 397 },
  );
  const configRef = normalizeOptionalString(input.configRef) ?? BRAND.deviceConfigPlaceholder;
  const caProvider = input.hexShieldConfig?.ca?.provider ?? "step-ca";
  const dnsProvider = input.hexShieldConfig?.dns?.provider ?? "hexdns";

  if (caProvider !== "step-ca") {
    throw new DeviceOnboardingError({
      code: "device_enrollment_ca_provider_unsupported",
      message: "device enrollment planning currently expects step-ca configuration",
      details: { caProvider },
    });
  }

  if (dnsProvider !== "hexdns") {
    throw new DeviceOnboardingError({
      code: "device_enrollment_dns_provider_unsupported",
      message: "device enrollment planning currently expects HexDNS DNS-01 configuration",
      details: { dnsProvider },
    });
  }

  return redactObject({
    ok: true,
    mode: DEVICE_ONBOARDING_MODE,
    identity,
    certificatePolicy: {
      profile: identity.profile,
      ttlDays: certTtlDays,
      tlsUsage: "mTLS client authentication",
      dnsSanValidationRequired: true,
      sanDns: identity.san.dns,
      sanUri: identity.san.uri,
    },
    materialPlan: {
      uniquePrivateMaterialRequired: true,
      privateMaterialGeneratedByHexShield: false,
      privateMaterialEmittedByHexShield: false,
      privateMaterialLocation: "device-local-keystore-or-hsm",
      csrFile: `devices/${identity.site}/${identity.fleet}/${identity.deviceId}/device.csr.pem`,
      certificateFile: `devices/${identity.site}/${identity.fleet}/${identity.deviceId}/device.crt.pem`,
      chainFile: `devices/${identity.site}/${identity.fleet}/${identity.deviceId}/chain.pem`,
      trustBundleFile: BRAND.deviceTrustBundleFile,
    },
    operatorSteps: [
      "generate a unique private key on the device or approved HSM",
      "create a CSR with the listed x509 subject and SANs",
      "submit the CSR to the private step-ca workflow after policy review",
      "install the issued certificate, chain, and trust bundle on the device",
      `run ${commandText("device", "check")} before enabling production access`,
    ],
    dryRunCommand: [
      BRAND.cliName,
      "cert",
      "dry-run",
      "--config",
      configRef,
      "--zone",
      identity.dnsZone,
      "--fqdn",
      identity.san.dns[0],
      "--json",
    ].join(" "),
    security: {
      liveCaCallPerformed: false,
      liveDnsCallPerformed: false,
      hexdnsManagerApiOnly: true,
      directPowerDnsAccess: false,
      directHexDnsPostgresAccess: false,
      zoneFileWrite: false,
      broadDnsAdminRequired: false,
      broadRotationRequiredForSingleDevice: false,
      rawDns01TxtLogged: false,
      privateMaterialLogged: false,
    },
  });
}

export function createDeviceRevocationRecord(input = {}) {
  const identity = normalizeDeviceIdentity(input);
  const reason = normalizeRequiredString(input.reason, "reason");
  const addedAt = normalizeIsoDate(input.addedAt ?? new Date(), "addedAt");

  return redactObject({
    version: 1,
    mode: DEVICE_REVOCATION_MODE,
    type: "device",
    action: "deny",
    deviceId: identity.deviceId,
    fleet: identity.fleet,
    site: identity.site,
    profile: identity.profile,
    x509Subject: identity.x509Subject,
    sanDns: identity.san.dns,
    sanUri: identity.san.uri,
    authorizationSubjectId: identity.authorizationClaims.subjectId,
    reason,
    addedAt,
    match: {
      deviceId: identity.deviceId,
      fleet: identity.fleet,
      site: identity.site,
      x509Subject: identity.x509Subject,
      sanUri: identity.san.uri[0],
      authorizationSubjectId: identity.authorizationClaims.subjectId,
    },
    security: {
      targetedDeviceOnly: true,
      broadRotationRequired: false,
      privateMaterialLogged: false,
      rawDns01TxtLogged: false,
    },
  });
}

export function evaluateDeviceAccess(input = {}) {
  const identity = normalizeDeviceIdentity(input);
  const entries = normalizeDeviceDenylist(input.denylist);
  const matched = entries.find((entry) => deviceDenylistEntryMatches(entry, identity));

  return redactObject({
    ok: !matched,
    mode: DEVICE_ACCESS_CHECK_MODE,
    decision: matched ? "deny" : "allow",
    blocked: Boolean(matched),
    identity: {
      deviceId: identity.deviceId,
      fleet: identity.fleet,
      site: identity.site,
      x509Subject: identity.x509Subject,
      sanDns: identity.san.dns,
      sanUri: identity.san.uri,
      authorizationSubjectId: identity.authorizationClaims.subjectId,
    },
    matched: matched
      ? {
        deviceId: matched.deviceId,
        fleet: matched.fleet,
        site: matched.site,
        reason: matched.reason,
        addedAt: matched.addedAt,
      }
      : null,
    checked: {
      entries: entries.length,
      targetedDeviceOnly: true,
    },
    security: {
      broadRotationRequired: false,
      privateMaterialLogged: false,
      rawDns01TxtLogged: false,
    },
    issues: matched
      ? [{
        code: "device_denylisted",
        message: "device identity is denylisted",
        deviceId: identity.deviceId,
        fleet: identity.fleet,
        site: identity.site,
      }]
      : [],
  });
}

export function loadDeviceDenylistFile(filePath) {
  if (!filePath) {
    return [];
  }

  try {
    return normalizeDeviceDenylist(JSON.parse(readFileSync(filePath, "utf8")));
  } catch (error) {
    throw new DeviceOnboardingError({
      code: "device_denylist_read_failed",
      message: "could not read device denylist JSON",
      details: {
        file: basename(String(filePath)),
        error: error.message,
      },
    });
  }
}

export function writeDeviceEnrollmentPlanFile(filePath, plan) {
  requireOutputPath(filePath);
  writeFileSync(filePath, `${JSON.stringify(redactObject(plan), null, 2)}\n`, "utf8");
  return { file: filePath, written: true };
}

export function upsertDeviceDenylistFile(filePath, record) {
  requireOutputPath(filePath);
  const entries = existsSync(filePath) ? loadDeviceDenylistFile(filePath) : [];
  const nextEntries = [
    ...entries.filter((entry) => !sameDevice(entry, record)),
    normalizeDeviceDenylistEntry(record),
  ];
  const document = {
    version: 1,
    kind: BRAND.deviceDenylistKind,
    entries: nextEntries,
  };
  writeFileSync(filePath, `${JSON.stringify(redactObject(document), null, 2)}\n`, "utf8");
  return { file: filePath, entries: nextEntries.length };
}

export function normalizeDeviceDenylist(document = []) {
  const entries = Array.isArray(document) ? document : document.entries;
  if (!Array.isArray(entries)) {
    throw new DeviceOnboardingError({
      code: "device_denylist_invalid",
      message: "device denylist must be a JSON array or an object with entries array",
      details: { shape: typeof document },
    });
  }

  return entries.map((entry) => normalizeDeviceDenylistEntry(entry));
}

function normalizeDeviceDenylistEntry(entry = {}) {
  if (entry.type !== "device" || entry.action !== "deny") {
    throw new DeviceOnboardingError({
      code: "device_denylist_entry_invalid",
      message: "device denylist entries must be type device with action deny",
      details: {
        type: entry.type,
        action: entry.action,
      },
    });
  }

  const identity = normalizeDeviceIdentity({
    deviceId: entry.deviceId,
    fleet: entry.fleet,
    site: entry.site,
    dnsZone: inferDnsZone(entry) ?? DEFAULT_DEVICE_TRUST_DOMAIN,
    profile: entry.profile ?? DEFAULT_DEVICE_PROFILE,
    trustDomain: inferTrustDomain(entry) ?? DEFAULT_DEVICE_TRUST_DOMAIN,
  });

  return {
    version: 1,
    mode: DEVICE_REVOCATION_MODE,
    type: "device",
    action: "deny",
    deviceId: identity.deviceId,
    fleet: identity.fleet,
    site: identity.site,
    profile: identity.profile,
    x509Subject: entry.x509Subject ?? identity.x509Subject,
    sanDns: Array.isArray(entry.sanDns) ? entry.sanDns : identity.san.dns,
    sanUri: Array.isArray(entry.sanUri) ? entry.sanUri : identity.san.uri,
    authorizationSubjectId: entry.authorizationSubjectId ?? identity.authorizationClaims.subjectId,
    reason: normalizeRequiredString(entry.reason, "reason"),
    addedAt: normalizeIsoDate(entry.addedAt ?? new Date(), "addedAt"),
    match: {
      deviceId: identity.deviceId,
      fleet: identity.fleet,
      site: identity.site,
      x509Subject: entry.match?.x509Subject ?? entry.x509Subject ?? identity.x509Subject,
      sanUri: entry.match?.sanUri ?? entry.sanUri?.[0] ?? identity.san.uri[0],
      authorizationSubjectId:
        entry.match?.authorizationSubjectId
        ?? entry.authorizationSubjectId
        ?? identity.authorizationClaims.subjectId,
    },
    security: {
      targetedDeviceOnly: true,
      broadRotationRequired: false,
      privateMaterialLogged: false,
      rawDns01TxtLogged: false,
    },
  };
}

function deviceDenylistEntryMatches(entry, identity) {
  return entry.deviceId === identity.deviceId
    && entry.fleet === identity.fleet
    && entry.site === identity.site
    && (
      entry.x509Subject === identity.x509Subject
      || entry.authorizationSubjectId === identity.authorizationClaims.subjectId
      || entry.sanUri.includes(identity.san.uri[0])
      || entry.sanDns.includes(identity.san.dns[0])
    );
}

function sameDevice(left, right) {
  return left.deviceId === right.deviceId
    && left.fleet === right.fleet
    && left.site === right.site;
}

function inferDnsZone(entry) {
  const firstDns = Array.isArray(entry.sanDns) ? entry.sanDns[0] : undefined;
  if (!firstDns) {
    return undefined;
  }

  const prefix = `${entry.deviceId}.${entry.fleet}.devices.`;
  return firstDns.startsWith(prefix) ? firstDns.slice(prefix.length) : undefined;
}

function inferTrustDomain(entry) {
  const firstUri = Array.isArray(entry.sanUri) ? entry.sanUri[0] : undefined;
  if (!firstUri?.startsWith("spiffe://")) {
    return undefined;
  }

  return firstUri.slice("spiffe://".length).split("/")[0];
}

function normalizeDeviceId(value) {
  const normalized = normalizeRequiredString(value, "deviceId").toLowerCase();
  if (!DEVICE_ID_PATTERN.test(normalized)) {
    throw new DeviceOnboardingError({
      code: "device_id_invalid",
      message: "deviceId must be a DNS-label-safe identifier between 3 and 63 characters",
      details: { field: "deviceId" },
    });
  }

  return normalized;
}

function normalizeDnsLabel(value, field) {
  const normalized = normalizeRequiredString(value, field).toLowerCase();
  if (!DNS_LABEL_PATTERN.test(normalized)) {
    throw new DeviceOnboardingError({
      code: "device_dns_label_invalid",
      message: `${field} must be a DNS-label-safe value`,
      details: { field },
    });
  }

  return normalized;
}

function normalizeDnsName(value, field) {
  const normalized = normalizeRequiredString(value, field).toLowerCase().replace(/\.$/, "");
  const labels = normalized.split(".");
  if (labels.length === 0 || labels.some((label) => !DNS_LABEL_PATTERN.test(label))) {
    throw new DeviceOnboardingError({
      code: "device_dns_name_invalid",
      message: `${field} must be a DNS name with safe labels`,
      details: { field },
    });
  }

  return normalized;
}

function normalizeProfile(value) {
  const normalized = normalizeRequiredString(value, "profile").toLowerCase();
  if (!PROFILE_PATTERN.test(normalized)) {
    throw new DeviceOnboardingError({
      code: "device_profile_invalid",
      message: "device profile must be a DNS-label-safe value",
      details: { field: "profile" },
    });
  }

  return normalized;
}

function normalizeRequiredString(value, field) {
  const normalized = String(value ?? "").trim();
  if (!normalized) {
    throw new DeviceOnboardingError({
      code: "device_required_field_missing",
      message: `${field} is required`,
      details: { field },
    });
  }

  return normalized;
}

function normalizeOptionalString(value) {
  const normalized = String(value ?? "").trim();
  return normalized || undefined;
}

function normalizePositiveInteger(value, field, { max } = {}) {
  const normalized = Number(value);
  if (!Number.isInteger(normalized) || normalized <= 0 || (max && normalized > max)) {
    throw new DeviceOnboardingError({
      code: "device_positive_integer_invalid",
      message: max
        ? `${field} must be a positive integer no greater than ${max}`
        : `${field} must be a positive integer`,
      details: { field },
    });
  }

  return normalized;
}

function normalizeIsoDate(value, field) {
  const date = value instanceof Date ? value : new Date(String(value));
  if (Number.isNaN(date.getTime())) {
    throw new DeviceOnboardingError({
      code: "device_date_invalid",
      message: `${field} must be a valid ISO timestamp`,
      details: { field },
    });
  }

  return date.toISOString();
}

function requireOutputPath(filePath) {
  if (!normalizeOptionalString(filePath)) {
    throw new DeviceOnboardingError({
      code: "device_output_path_required",
      message: "output file path is required",
    });
  }
}
