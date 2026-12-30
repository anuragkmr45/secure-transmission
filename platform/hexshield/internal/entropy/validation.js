import { redactObject, redactSensitive } from "../logging/redaction.js";

export const ENTROPY_MODE_OS_HWRNG = "os-hwrng";
export const DEFAULT_HWRNG_DEVICE = "/dev/hwrng";
export const DEFAULT_ENTROPY_SERVICE = "rngd";
export const DEFAULT_ENTROPY_EVIDENCE_DIR = "evidence/entropy";
export const ENTROPY_STATUS = Object.freeze({
  PASS: "PASS",
  WARN: "WARN",
  FAIL: "FAIL",
  NOT_VERIFIED: "NOT_VERIFIED",
});

const FORBIDDEN_ENTROPY_KEYS = new Set([
  "seed",
  "randomSeed",
  "seed_file",
  "seedFile",
  "rawEntropy",
  "raw_entropy",
  "entropyBytes",
  "entropy_bytes",
  "qrngBytes",
  "qrng_bytes",
  "randomBytes",
  "random_bytes",
  "privateKey",
  "private_key",
  "keyMaterial",
  "key_material",
]);

export class EntropyEvidenceError extends Error {
  constructor({ code = "entropy_evidence_error", message = "entropy evidence inspection failed", details = {} } = {}) {
    super(redactSensitive(message));
    this.name = "EntropyEvidenceError";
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

export function validateEntropyConfig(config = {}, context = {}) {
  const normalized = normalizeEntropyConfig(config, context);
  const findings = [];

  if (!normalized.configured) {
    return {
      valid: true,
      config: normalized,
      findings,
    };
  }

  scanForbiddenEntropyKeys(normalized.entropySection, "hex_shield.entropy", findings);

  if (normalized.mode !== ENTROPY_MODE_OS_HWRNG) {
    findings.push(finding({
      severity: "error",
      code: "entropy_mode_unsupported",
      message: "only entropy mode os-hwrng is supported",
      path: "hex_shield.entropy.mode",
    }));
  }

  if (normalized.device !== DEFAULT_HWRNG_DEVICE) {
    findings.push(finding({
      severity: "error",
      code: "entropy_device_unsupported",
      message: "entropy device must be /dev/hwrng",
      path: "hex_shield.entropy.device",
    }));
  }

  if (normalized.allowRawSeedInConfig === true) {
    findings.push(finding({
      severity: "critical",
      code: "entropy_raw_seed_forbidden",
      message: "raw seed material is forbidden in HexShield config",
      path: "hex_shield.entropy.allow_raw_seed_in_config",
    }));
  }

  return {
    valid: findings.length === 0,
    config: normalized,
    findings,
  };
}

export function normalizeEntropyConfig(config = {}, context = {}) {
  const root = config.hex_shield ?? config;
  const entropy = root.entropy ?? {};
  const environment = context.environment ?? root.environment ?? "dev";
  const productionLike = environment === "prod" || environment === "stage";
  const configured = entropy !== undefined && entropy !== null && Object.keys(entropy).length > 0;

  return {
    configured,
    entropySection: entropy,
    environment,
    productionLike,
    mode: stringOrDefault(entropy.mode, ENTROPY_MODE_OS_HWRNG),
    device: stringOrDefault(entropy.device, DEFAULT_HWRNG_DEVICE),
    service: stringOrDefault(entropy.service, DEFAULT_ENTROPY_SERVICE),
    requireKernelEntropyPool: booleanOrDefault(entropy.require_kernel_entropy_pool, true),
    evidenceDir: context.evidenceDir ?? stringOrDefault(entropy.evidence_dir, DEFAULT_ENTROPY_EVIDENCE_DIR),
    expectedDriver: optionalString(entropy.expected_driver),
    expectedAvailableDriver: optionalString(entropy.expected_available_driver),
    requireRngd: booleanOrDefault(entropy.require_rngd, productionLike),
    requireVendorHealth: booleanOrDefault(entropy.require_vendor_health, productionLike),
    requireKeyGenerationEvidence: booleanOrDefault(context.requireKeyGenerationEvidence, productionLike),
    allowRawSeedInConfig: entropy.allow_raw_seed_in_config ?? false,
  };
}

export function entropyStatusFromFindings(findings) {
  if (findings.some((entry) => entry.severity === "critical" || entry.severity === "error")) {
    return ENTROPY_STATUS.FAIL;
  }

  if (findings.some((entry) => entry.severity === "warning")) {
    return ENTROPY_STATUS.WARN;
  }

  if (findings.some((entry) => entry.severity === "not_verified")) {
    return ENTROPY_STATUS.NOT_VERIFIED;
  }

  return ENTROPY_STATUS.PASS;
}

export function entropyFinding(input) {
  return finding(input);
}

function scanForbiddenEntropyKeys(value, path, findings) {
  if (Array.isArray(value)) {
    value.forEach((entry, index) => scanForbiddenEntropyKeys(entry, `${path}[${index}]`, findings));
    return;
  }

  if (!value || typeof value !== "object" || Object.getPrototypeOf(value) !== Object.prototype) {
    return;
  }

  for (const [key, entry] of Object.entries(value)) {
    const entryPath = `${path}.${key}`;
    if (FORBIDDEN_ENTROPY_KEYS.has(key)) {
      findings.push(finding({
        severity: "critical",
        code: "entropy_secret_field_forbidden",
        message: "raw entropy, seed, random bytes, and private key material are forbidden",
        path: entryPath,
      }));
    }

    scanForbiddenEntropyKeys(entry, entryPath, findings);
  }
}

function finding({ severity = "warning", code, message, path, details = {} }) {
  return redactObject({
    severity,
    code,
    message,
    path,
    details,
  });
}

function stringOrDefault(value, fallback) {
  return typeof value === "string" && value.trim() ? value.trim() : fallback;
}

function optionalString(value) {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

function booleanOrDefault(value, fallback) {
  return typeof value === "boolean" ? value : fallback;
}
