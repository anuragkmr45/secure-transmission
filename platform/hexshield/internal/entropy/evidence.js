import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

import { redactObject, redactSensitive } from "../logging/redaction.js";
import { entropyFinding, ENTROPY_STATUS } from "./validation.js";

const EVIDENCE_FILES = Object.freeze({
  sysfs: "hwrng-sysfs.json",
  rngd: "rngd-status.txt",
  vendorHealth: "vendor-health-redacted.json",
  keyGeneration: "keygen-runtime.json",
  operatorAttestation: "operator-attestation.json",
});

const FORBIDDEN_EVIDENCE_KEYS = new Set([
  "seed",
  "randomSeed",
  "seedFile",
  "rawEntropy",
  "raw_entropy",
  "entropyBytes",
  "entropy_bytes",
  "qrngBytes",
  "qrng_bytes",
  "randomBytes",
  "random_bytes",
  "hwrng_dump",
  "rng_dump",
  "qrngToken",
  "qrng_api_key",
  "vendorHealthToken",
  "privateKey",
  "private_key",
  "keyMaterial",
  "key_material",
]);

export function readHwRandomSysfs(options = {}) {
  const sysfsRoot = options.sysfsRoot ?? "/sys/class/misc/hw_random";
  const availablePath = join(sysfsRoot, "rng_available");
  const currentPath = join(sysfsRoot, "rng_current");
  const availableText = readOptionalText(availablePath);
  const currentText = readOptionalText(currentPath);

  return redactObject({
    sysfsRoot,
    rngAvailablePresent: availableText !== null,
    rngCurrentPresent: currentText !== null,
    rngAvailable: availableText ? splitDrivers(availableText) : [],
    rngCurrent: currentText ? currentText.trim() : null,
    source: "sysfs",
  });
}

export function inspectEntropyEvidenceDir(evidenceDir, options = {}) {
  const resolvedDir = resolve(evidenceDir);
  const findings = [];
  const exists = existsSync(resolvedDir);
  let directory = false;
  let files = [];

  if (exists) {
    try {
      const stats = statSync(resolvedDir);
      directory = stats.isDirectory();
      files = directory ? readdirSync(resolvedDir).sort() : [];
    } catch (error) {
      findings.push(entropyFinding({
        severity: "error",
        code: "entropy_evidence_dir_unreadable",
        message: "entropy evidence directory could not be inspected",
        path: "entropy.evidenceDir",
        details: { error: redactSensitive(error.message) },
      }));
    }
  }

  if (!exists || !directory) {
    findings.push(entropyFinding({
      severity: options.productionLike ? "error" : "not_verified",
      code: "entropy_evidence_dir_missing",
      message: "entropy evidence directory is missing",
      path: "entropy.evidenceDir",
    }));
  }

  const rngd = inspectRngdEvidence(resolvedDir, { exists: exists && directory });
  const vendorHealth = inspectVendorHealthEvidence(resolvedDir, { exists: exists && directory });
  const keyGeneration = inspectKeyGenerationEvidence(resolvedDir, { exists: exists && directory });
  const operatorAttestation = inspectJsonEvidence(resolvedDir, EVIDENCE_FILES.operatorAttestation, { exists: exists && directory });
  const sysfs = inspectJsonEvidence(resolvedDir, EVIDENCE_FILES.sysfs, { exists: exists && directory });

  findings.push(
    ...rngd.findings,
    ...vendorHealth.findings,
    ...keyGeneration.findings,
    ...operatorAttestation.findings,
    ...sysfs.findings,
  );

  return redactObject({
    evidenceDir: resolvedDir,
    exists,
    directory,
    files,
    rngd,
    vendorHealth,
    keyGeneration,
    operatorAttestation,
    sysfs,
    findings,
  });
}

export function redactEntropyEvidence(result) {
  return redactObject(result);
}

function inspectRngdEvidence(dir, options) {
  const filePath = join(dir, EVIDENCE_FILES.rngd);
  if (!options.exists || !existsSync(filePath)) {
    return {
      required: false,
      evidencePresent: false,
      active: false,
      source: "evidence-dir",
      file: EVIDENCE_FILES.rngd,
      findings: [],
    };
  }

  const text = readOptionalText(filePath) ?? "";
  const active = /(active|running|started|healthy|enabled)/i.test(text) &&
    !/(inactive|failed|dead|stopped)/i.test(text);

  return {
    required: false,
    evidencePresent: true,
    active,
    source: "evidence-dir",
    file: EVIDENCE_FILES.rngd,
    findings: scanEvidenceText(text, `entropy.evidence.${EVIDENCE_FILES.rngd}`),
  };
}

function inspectVendorHealthEvidence(dir, options) {
  const inspected = inspectJsonEvidence(dir, EVIDENCE_FILES.vendorHealth, options);
  if (!inspected.evidencePresent) {
    return {
      required: false,
      evidencePresent: false,
      status: ENTROPY_STATUS.NOT_VERIFIED,
      file: EVIDENCE_FILES.vendorHealth,
      findings: inspected.findings,
    };
  }

  const status = normalizeEvidenceStatus(inspected.data?.status ?? inspected.data?.health ?? inspected.data?.ok);
  return {
    required: false,
    evidencePresent: true,
    status,
    file: EVIDENCE_FILES.vendorHealth,
    data: inspected.data,
    findings: inspected.findings,
  };
}

function inspectKeyGenerationEvidence(dir, options) {
  const inspected = inspectJsonEvidence(dir, EVIDENCE_FILES.keyGeneration, options);
  if (!inspected.evidencePresent) {
    return {
      evidencePresent: false,
      externalOnly: true,
      hexShieldGeneratedKeys: false,
      file: EVIDENCE_FILES.keyGeneration,
      findings: inspected.findings,
    };
  }

  const generatedKeys = inspected.data?.hexShieldGeneratedKeys === true ||
    inspected.data?.hex_shield_kit_generated_keys === true;
  const externalOnly = inspected.data?.externalOnly !== false && inspected.data?.external_only !== false;
  const findings = [...inspected.findings];

  if (generatedKeys) {
    findings.push(entropyFinding({
      severity: "critical",
      code: "entropy_hexshield_generated_keys",
      message: "HexShield must not generate production private/public keys",
      path: `entropy.evidence.${EVIDENCE_FILES.keyGeneration}`,
    }));
  }

  return {
    evidencePresent: true,
    externalOnly,
    hexShieldGeneratedKeys: generatedKeys,
    file: EVIDENCE_FILES.keyGeneration,
    data: inspected.data,
    findings,
  };
}

function inspectJsonEvidence(dir, fileName, options) {
  const filePath = join(dir, fileName);
  if (!options.exists || !existsSync(filePath)) {
    return {
      evidencePresent: false,
      file: fileName,
      data: null,
      findings: [],
    };
  }

  const text = readOptionalText(filePath) ?? "";
  const findings = scanEvidenceText(text, `entropy.evidence.${fileName}`);
  try {
    const data = JSON.parse(text);
    findings.push(...scanForbiddenEvidenceKeys(data, `entropy.evidence.${fileName}`));
    return redactObject({
      evidencePresent: true,
      file: fileName,
      data,
      findings,
    });
  } catch (error) {
    return {
      evidencePresent: true,
      file: fileName,
      data: null,
      findings: [
        ...findings,
        entropyFinding({
          severity: "warning",
          code: "entropy_evidence_json_invalid",
          message: "entropy JSON evidence could not be parsed",
          path: `entropy.evidence.${fileName}`,
          details: { error: redactSensitive(error.message) },
        }),
      ],
    };
  }
}

function scanEvidenceText(text, path) {
  if (!text) {
    return [];
  }

  const findings = [];
  if (/(seed|rawEntropy|raw_entropy|entropyBytes|qrngBytes|hwrng_dump|rng_dump)\s*[:=]/i.test(text)) {
    findings.push(entropyFinding({
      severity: "critical",
      code: "entropy_raw_material_in_evidence",
      message: "entropy evidence appears to include raw seed or random material",
      path,
    }));
  }

  return findings;
}

function scanForbiddenEvidenceKeys(value, path) {
  if (Array.isArray(value)) {
    return value.flatMap((entry, index) => scanForbiddenEvidenceKeys(entry, `${path}[${index}]`));
  }

  if (!value || typeof value !== "object" || Object.getPrototypeOf(value) !== Object.prototype) {
    return [];
  }

  return Object.entries(value).flatMap(([key, entry]) => {
    const entryPath = `${path}.${key}`;
    const findings = FORBIDDEN_EVIDENCE_KEYS.has(key) && !isRedactedPlaceholder(entry)
      ? [entropyFinding({
        severity: "critical",
        code: "entropy_raw_material_in_evidence",
        message: "entropy evidence includes forbidden seed, raw entropy, token, or key material field",
        path: entryPath,
      })]
      : [];
    return [...findings, ...scanForbiddenEvidenceKeys(entry, entryPath)];
  });
}

function isRedactedPlaceholder(value) {
  if (typeof value !== "string") {
    return false;
  }

  return /^(<redacted>|\[REDACTED\])$/i.test(value.trim());
}

function readOptionalText(filePath) {
  try {
    return readFileSync(filePath, "utf8");
  } catch {
    return null;
  }
}

function splitDrivers(text) {
  return text.trim().split(/\s+/).filter(Boolean);
}

function normalizeEvidenceStatus(value) {
  if (value === true) {
    return ENTROPY_STATUS.PASS;
  }

  const normalized = String(value ?? "").trim().toUpperCase();
  if (["PASS", "OK", "HEALTHY", "ACTIVE"].includes(normalized)) {
    return ENTROPY_STATUS.PASS;
  }

  if (["WARN", "WARNING"].includes(normalized)) {
    return ENTROPY_STATUS.WARN;
  }

  if (["FAIL", "FAILED", "ERROR", "UNHEALTHY"].includes(normalized)) {
    return ENTROPY_STATUS.FAIL;
  }

  return ENTROPY_STATUS.NOT_VERIFIED;
}
