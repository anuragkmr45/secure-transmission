import { existsSync, statSync } from "node:fs";

import { redactObject, redactSensitive } from "../logging/redaction.js";
import {
  inspectEntropyEvidenceDir,
  readHwRandomSysfs,
  redactEntropyEvidence,
} from "./evidence.js";
import {
  ENTROPY_MODE_OS_HWRNG,
  ENTROPY_STATUS,
  entropyFinding,
  entropyStatusFromFindings,
  normalizeEntropyConfig,
  validateEntropyConfig,
} from "./validation.js";

const SEED_IN_CONFIG_FINDING_CODES = new Set([
  "entropy_raw_seed_forbidden",
  "entropy_secret_field_forbidden",
]);

export function inspectOsHwrng(config = {}, options = {}) {
  const validation = validateEntropyConfig(config, options);
  const entropyConfig = validation.config;
  const findings = [...validation.findings];

  if (!entropyConfig.configured) {
    return redactEntropyEvidence({
      entropy: baseEntropyResult(entropyConfig, {
        status: ENTROPY_STATUS.NOT_VERIFIED,
        seedInConfig: hasSeedInConfig(entropyConfig, findings),
        findings,
      }),
    });
  }

  const devicePath = options.hwrngDevicePath ?? entropyConfig.device;
  const device = inspectHwrngDevice(devicePath);
  const sysfs = readHwRandomSysfs({ sysfsRoot: options.sysfsRoot });
  const evidenceDir = options.evidenceDir ?? entropyConfig.evidenceDir;
  const evidence = inspectEntropyEvidenceDir(evidenceDir, {
    productionLike: entropyConfig.productionLike,
  });

  findings.push(...device.findings, ...evidence.findings);
  addPolicyFindings({ entropyConfig, device, sysfs, evidence, findings });

  const status = entropyStatusFromFindings(findings);
  return redactEntropyEvidence({
    entropy: baseEntropyResult(entropyConfig, {
      devicePresent: device.present,
      devicePath,
      deviceType: device.type,
      sysfs,
      rngd: {
        required: entropyConfig.requireRngd,
        evidencePresent: evidence.rngd.evidencePresent,
        active: evidence.rngd.active,
        source: evidence.rngd.source,
      },
      vendorHealth: {
        required: entropyConfig.requireVendorHealth,
        evidencePresent: evidence.vendorHealth.evidencePresent,
        status: evidence.vendorHealth.status,
      },
      keyGeneration: {
        externalOnly: evidence.keyGeneration.externalOnly,
        hexShieldGeneratedKeys: evidence.keyGeneration.hexShieldGeneratedKeys,
        evidencePresent: evidence.keyGeneration.evidencePresent,
      },
      evidence,
      status,
      seedInConfig: hasSeedInConfig(entropyConfig, findings),
      findings,
    }),
  });
}

export function summarizeEntropyStatus(result) {
  const entropy = result.entropy ?? result;
  return redactObject({
    configured: entropy.configured,
    mode: entropy.mode,
    status: entropy.status,
    devicePresent: entropy.devicePresent,
    rngdEvidencePresent: entropy.rngd?.evidencePresent,
    vendorHealthEvidencePresent: entropy.vendorHealth?.evidencePresent,
    keyGenerationEvidencePresent: entropy.keyGeneration?.evidencePresent,
    findingCount: entropy.findings?.length ?? 0,
    rawRandomBytesRead: false,
    rawRandomBytesLogged: false,
    seedInConfig: entropy.seedInConfig === true,
    hexShieldGeneratedKeys: entropy.keyGeneration?.hexShieldGeneratedKeys === true,
  });
}

function baseEntropyResult(entropyConfig, overrides = {}) {
  return {
    configured: entropyConfig.configured,
    mode: entropyConfig.mode,
    device: entropyConfig.device,
    devicePresent: false,
    deviceMetadataOnly: true,
    rawRandomBytesRead: false,
    rawRandomBytesLogged: false,
    seedInConfig: false,
    hexShieldGeneratedKeys: false,
    sysfs: {
      rngAvailablePresent: false,
      rngCurrentPresent: false,
      rngAvailable: [],
      rngCurrent: null,
    },
    rngd: {
      required: entropyConfig.requireRngd,
      evidencePresent: false,
      active: false,
      source: "evidence-dir",
    },
    vendorHealth: {
      required: entropyConfig.requireVendorHealth,
      evidencePresent: false,
      status: ENTROPY_STATUS.NOT_VERIFIED,
    },
    keyGeneration: {
      externalOnly: true,
      hexShieldGeneratedKeys: false,
      evidencePresent: false,
    },
    status: ENTROPY_STATUS.NOT_VERIFIED,
    findings: [],
    ...overrides,
  };
}

function hasSeedInConfig(entropyConfig, findings) {
  return entropyConfig.allowRawSeedInConfig === true ||
    findings.some((entry) => SEED_IN_CONFIG_FINDING_CODES.has(entry.code));
}

function inspectHwrngDevice(devicePath) {
  const findings = [];
  if (!existsSync(devicePath)) {
    findings.push(entropyFinding({
      severity: "error",
      code: "entropy_hwrng_device_missing",
      message: "configured HWRNG device is missing",
      path: "entropy.device",
      details: { device: devicePath },
    }));
    return {
      present: false,
      type: "missing",
      findings,
    };
  }

  try {
    const stats = statSync(devicePath);
    return {
      present: true,
      type: stats.isCharacterDevice() ? "character-device" : stats.isFile() ? "file-fixture" : "other",
      findings,
    };
  } catch (error) {
    findings.push(entropyFinding({
      severity: "error",
      code: "entropy_hwrng_device_stat_failed",
      message: "configured HWRNG device metadata could not be inspected",
      path: "entropy.device",
      details: { error: redactSensitive(error.message) },
    }));
    return {
      present: false,
      type: "unknown",
      findings,
    };
  }
}

function addPolicyFindings({ entropyConfig, device, sysfs, evidence, findings }) {
  if (entropyConfig.mode !== ENTROPY_MODE_OS_HWRNG) {
    return;
  }

  if (!device.present) {
    return;
  }

  if (entropyConfig.requireKernelEntropyPool) {
    if (sysfs.rngAvailablePresent !== true || sysfs.rngCurrentPresent !== true) {
      findings.push(entropyFinding({
        severity: entropyConfig.productionLike ? "error" : "not_verified",
        code: "entropy_kernel_pool_evidence_missing",
        message: "kernel HWRNG sysfs evidence is missing",
        path: "entropy.sysfs",
      }));
    }

    if (entropyConfig.expectedDriver && sysfs.rngCurrent && sysfs.rngCurrent !== entropyConfig.expectedDriver) {
      findings.push(entropyFinding({
        severity: "error",
        code: "entropy_current_driver_mismatch",
        message: "current HWRNG driver does not match expected driver",
        path: "entropy.sysfs.rngCurrent",
      }));
    }

    if (
      entropyConfig.expectedAvailableDriver &&
      sysfs.rngAvailable.length > 0 &&
      !sysfs.rngAvailable.includes(entropyConfig.expectedAvailableDriver)
    ) {
      findings.push(entropyFinding({
        severity: "error",
        code: "entropy_available_driver_missing",
        message: "expected HWRNG driver is not present in rng_available evidence",
        path: "entropy.sysfs.rngAvailable",
      }));
    }
  }

  if (entropyConfig.requireRngd) {
    if (!evidence.rngd.evidencePresent) {
      findings.push(entropyFinding({
        severity: entropyConfig.productionLike ? "error" : "not_verified",
        code: "entropy_rngd_evidence_missing",
        message: "rngd/rng-tools evidence is required but missing",
        path: "entropy.rngd",
      }));
    } else if (evidence.rngd.active !== true) {
      findings.push(entropyFinding({
        severity: "error",
        code: "entropy_rngd_not_active",
        message: "rngd/rng-tools evidence does not show an active service",
        path: "entropy.rngd",
      }));
    }
  }

  if (entropyConfig.requireVendorHealth) {
    if (!evidence.vendorHealth.evidencePresent) {
      findings.push(entropyFinding({
        severity: entropyConfig.productionLike ? "error" : "not_verified",
        code: "entropy_vendor_health_missing",
        message: "vendor health evidence is required but missing",
        path: "entropy.vendorHealth",
      }));
    } else if (evidence.vendorHealth.status !== ENTROPY_STATUS.PASS) {
      findings.push(entropyFinding({
        severity: "error",
        code: "entropy_vendor_health_not_passing",
        message: "vendor health evidence is not PASS",
        path: "entropy.vendorHealth",
      }));
    }
  }

  if (entropyConfig.requireKeyGenerationEvidence && !evidence.keyGeneration.evidencePresent) {
    findings.push(entropyFinding({
      severity: entropyConfig.productionLike ? "error" : "not_verified",
      code: "entropy_keygen_evidence_missing",
      message: "external key-generation evidence is required but missing",
      path: "entropy.keyGeneration",
    }));
  }
}
