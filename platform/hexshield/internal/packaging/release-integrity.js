import { createHash, sign, verify } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve, sep } from "node:path";

import { redactObject } from "../logging/redaction.js";
import { version } from "../version/version.js";
import { BRAND } from "../brand/identity.js";
import {
  OFFLINE_BUNDLE_MODE,
  OFFLINE_CHECKSUMS_FILE,
  OFFLINE_MANIFEST_FILE,
  verifyOfflineBundle,
} from "./offline.js";

export const RELEASE_ATTESTATION_FILE = "release-attestation.hexshield.json";
const RELEASE_ATTESTATION_MODE = "offline-release-attestation";
const RELEASE_ATTESTATION_SCHEMA_VERSION = 1;

export function createReleaseAttestation(input = {}) {
  const context = normalizeCreateContext(input);
  const manifestPath = resolveInside(context.bundleDir, OFFLINE_MANIFEST_FILE);
  const checksumsPath = resolveInside(context.bundleDir, OFFLINE_CHECKSUMS_FILE);
  const manifest = readJsonFile(manifestPath);
  const payload = {
    schemaVersion: RELEASE_ATTESTATION_SCHEMA_VERSION,
    mode: RELEASE_ATTESTATION_MODE,
    generatedAt: context.generatedAt,
    product: {
      name: BRAND.packageName,
      version: context.releaseVersion,
      runtimeVersion: version,
    },
    source: {
      commit: context.sourceCommit,
      dirty: context.sourceDirty,
    },
    bundle: {
      mode: OFFLINE_BUNDLE_MODE,
      name: manifest.bundle?.name ?? BRAND.offlineBundleName,
      manifestPath: OFFLINE_MANIFEST_FILE,
      manifestSha256: sha256File(manifestPath),
      checksumsPath: OFFLINE_CHECKSUMS_FILE,
      checksumsSha256: sha256File(checksumsPath),
      artifactCount: Array.isArray(manifest.artifacts) ? manifest.artifacts.length : 0,
      artifactSetSha256: sha256String(canonicalJson(artifactBinding(manifest))),
      totalBytes: Array.isArray(manifest.artifacts) ? sumArtifactBytes(manifest.artifacts) : 0,
      externalNetworkRequired: false,
    },
    upgrade: {
      fromVersion: context.previousVersion,
      toVersion: context.releaseVersion,
      antiRollbackFloor: context.antiRollbackFloor,
      rollbackAllowedTo: context.rollbackAllowedTo,
      rollbackRequiresExplicitTarget: true,
    },
    security: {
      signatureAlgorithm: "Ed25519",
      provenanceIncluded: true,
      noExternalNetworkRequired: true,
      rawSecretsPrinted: false,
      rawDns01ValuesPrinted: false,
      privateKeysPrinted: false,
      productionReadyClaimed: false,
      humanSignoffIncluded: false,
    },
  };
  const signed = signPayload(payload, context.signingKey, context.keyId);
  writeJsonFile(resolveInside(context.bundleDir, RELEASE_ATTESTATION_FILE), signed);
  return redactObject({
    ok: true,
    mode: RELEASE_ATTESTATION_MODE,
    action: "attest",
    bundleDir: context.bundleDir,
    attestationPath: resolveInside(context.bundleDir, RELEASE_ATTESTATION_FILE),
    releaseVersion: context.releaseVersion,
    sourceCommit: context.sourceCommit,
    keyId: context.keyId,
    containsReleaseSigningEvidence: true,
    containsProvenanceEvidence: true,
    containsProductionSigningEvidence: false,
    containsHumanSignoff: false,
  });
}

export function verifyReleaseAttestation(input = {}) {
  const context = normalizeVerifyContext(input);
  const attestationPath = resolveInside(context.bundleDir, RELEASE_ATTESTATION_FILE);
  const signed = readJsonFile(attestationPath);
  const issues = validateSignedAttestation(context, signed);
  const ok = issues.length === 0;
  return redactObject({
    ok,
    mode: RELEASE_ATTESTATION_MODE,
    action: "verify",
    bundleDir: context.bundleDir,
    checkedAt: context.checkedAt,
    releaseVersion: signed.payload?.product?.version ?? null,
    sourceCommit: signed.payload?.source?.commit ?? null,
    keyId: signed.signature?.keyId ?? null,
    issues,
    upgrade: {
      currentVersion: context.currentVersion,
      minimumAllowedVersion: context.minimumAllowedVersion,
      allowRollbackToVersion: context.allowRollbackToVersion,
      rollbackAllowed: Boolean(context.allowRollbackToVersion && signed.payload?.product?.version === context.allowRollbackToVersion),
    },
    security: {
      signatureAlgorithm: signed.signature?.algorithm ?? "unknown",
      externalNetworkAccessed: false,
      rawSecretsPrinted: false,
      rawDns01ValuesPrinted: false,
      privateKeysPrinted: false,
      productionReadyClaimed: false,
      humanSignoffIncluded: false,
    },
  });
}

function normalizeCreateContext(input) {
  const releaseVersion = requiredString(input.releaseVersion, "releaseVersion");
  return {
    bundleDir: resolve(requiredString(input.bundleDir, "bundleDir")),
    releaseVersion,
    previousVersion: requiredString(input.previousVersion, "previousVersion"),
    sourceCommit: requiredString(input.sourceCommit, "sourceCommit"),
    sourceDirty: input.sourceDirty === true,
    signingKey: input.signingKey ?? requiredValue(input.privateKey, "signingKey"),
    keyId: normalizeKeyId(input.keyId ?? "local-release-key"),
    generatedAt: normalizeDate(input.generatedAt ?? input.now ?? new Date()).toISOString(),
    antiRollbackFloor: input.antiRollbackFloor ?? releaseVersion,
    rollbackAllowedTo: input.rollbackAllowedTo ?? input.previousVersion,
  };
}

function normalizeVerifyContext(input) {
  return {
    bundleDir: resolve(requiredString(input.bundleDir, "bundleDir")),
    publicKey: requiredValue(input.publicKey ?? input.verificationKey, "publicKey"),
    currentVersion: input.currentVersion ? String(input.currentVersion) : null,
    minimumAllowedVersion: input.minimumAllowedVersion ? String(input.minimumAllowedVersion) : null,
    allowRollbackToVersion: input.allowRollbackToVersion ? String(input.allowRollbackToVersion) : null,
    checkedAt: normalizeDate(input.checkedAt ?? input.now ?? new Date()).toISOString(),
  };
}

function validateSignedAttestation(context, signed) {
  const issues = [];
  if (!signed || typeof signed !== "object" || !signed.payload || !signed.signature) {
    return [{
      code: "release_attestation_invalid",
      message: "release attestation must include payload and signature",
    }];
  }

  if (signed.payload.schemaVersion !== RELEASE_ATTESTATION_SCHEMA_VERSION || signed.payload.mode !== RELEASE_ATTESTATION_MODE) {
    issues.push({
      code: "release_attestation_schema_invalid",
      message: "release attestation schema or mode is unsupported",
    });
  }

  if (signed.signature.algorithm !== "Ed25519") {
    issues.push({
      code: "release_signature_algorithm_invalid",
      message: "release attestation must use Ed25519",
    });
  }

  if (!verifyPayload(signed.payload, signed.signature, context.publicKey)) {
    issues.push({
      code: "release_signature_invalid",
      message: "release attestation signature did not verify",
    });
  }

  const manifestPath = resolveInside(context.bundleDir, OFFLINE_MANIFEST_FILE);
  const checksumsPath = resolveInside(context.bundleDir, OFFLINE_CHECKSUMS_FILE);
  if (signed.payload.bundle?.manifestSha256 !== sha256File(manifestPath)) {
    issues.push({
      code: "release_manifest_hash_mismatch",
      message: "release attestation manifest hash does not match bundle",
    });
  }
  if (signed.payload.bundle?.checksumsSha256 !== sha256File(checksumsPath)) {
    issues.push({
      code: "release_checksums_hash_mismatch",
      message: "release attestation checksums hash does not match bundle",
    });
  }

  try {
    const manifest = readJsonFile(manifestPath);
    const expectedBinding = artifactBinding(manifest);
    if (signed.payload.bundle?.artifactCount !== expectedBinding.artifacts.length) {
      issues.push({
        code: "release_artifact_count_mismatch",
        message: "release attestation artifact count does not match bundle manifest",
      });
    }
    if (signed.payload.bundle?.totalBytes !== sumArtifactBytes(expectedBinding.artifacts)) {
      issues.push({
        code: "release_artifact_size_mismatch",
        message: "release attestation artifact byte total does not match bundle manifest",
      });
    }
    if (signed.payload.bundle?.artifactSetSha256 !== sha256String(canonicalJson(expectedBinding))) {
      issues.push({
        code: "release_artifact_set_mismatch",
        message: "release attestation artifact set hash does not match bundle manifest",
      });
    }
  } catch (error) {
    issues.push({
      code: "release_manifest_read_failed",
      message: "release attestation could not read offline bundle manifest",
      detail: error.message,
    });
  }

  try {
    const offlineVerification = verifyOfflineBundle({
      bundleDir: context.bundleDir,
      now: context.checkedAt,
    });
    if (!offlineVerification.ok) {
      issues.push({
        code: "release_offline_bundle_verification_failed",
        message: "release attestation requires complete offline bundle verification to pass",
        offlineIssues: offlineVerification.issues.map((issue) => ({
          code: issue.code,
          path: issue.path ?? null,
          message: issue.message,
        })),
      });
    }
  } catch (error) {
    issues.push({
      code: "release_offline_bundle_verification_failed",
      message: "release attestation requires complete offline bundle verification to pass",
      detail: error.message,
    });
  }

  const releaseVersion = signed.payload.product?.version;
  if (context.minimumAllowedVersion && compareVersions(releaseVersion, context.minimumAllowedVersion) < 0) {
    issues.push({
      code: "release_anti_rollback_floor_violation",
      message: "release version is below the configured anti-rollback floor",
      releaseVersion,
      minimumAllowedVersion: context.minimumAllowedVersion,
    });
  }

  if (context.currentVersion && compareVersions(releaseVersion, context.currentVersion) < 0 && releaseVersion !== context.allowRollbackToVersion) {
    issues.push({
      code: "release_rollback_not_allowed",
      message: "release rollback requires an explicit allowed rollback target",
      currentVersion: context.currentVersion,
      releaseVersion,
    });
  }

  return issues;
}

function signPayload(payload, signingKey, keyId) {
  const signatureInput = Buffer.from(canonicalJson(payload));
  return {
    payload,
    signature: {
      algorithm: "Ed25519",
      keyId,
      value: sign(null, signatureInput, signingKey).toString("base64url"),
    },
  };
}

function verifyPayload(payload, signature, publicKey) {
  try {
    return verify(null, Buffer.from(canonicalJson(payload)), publicKey, Buffer.from(signature.value ?? "", "base64url"));
  } catch {
    return false;
  }
}

function compareVersions(left, right) {
  const leftParts = parseVersion(left);
  const rightParts = parseVersion(right);
  for (let index = 0; index < Math.max(leftParts.length, rightParts.length); index += 1) {
    const leftPart = leftParts[index] ?? 0;
    const rightPart = rightParts[index] ?? 0;
    if (leftPart !== rightPart) {
      return leftPart > rightPart ? 1 : -1;
    }
  }
  return 0;
}

function parseVersion(value) {
  return String(value ?? "")
    .split(/[^0-9]+/)
    .filter(Boolean)
    .map((part) => Number(part));
}

function canonicalJson(value) {
  if (Array.isArray(value)) {
    return `[${value.map((entry) => canonicalJson(entry)).join(",")}]`;
  }
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function artifactBinding(manifest) {
  const artifacts = Array.isArray(manifest.artifacts) ? manifest.artifacts : [];
  return {
    artifacts: artifacts.map((artifact) => ({
      path: String(artifact.path ?? ""),
      bytes: Number(artifact.bytes ?? -1),
      sha256: String(artifact.sha256 ?? ""),
    })).sort((left, right) => left.path.localeCompare(right.path)),
  };
}

function sumArtifactBytes(artifacts) {
  return artifacts.reduce((sum, artifact) => sum + Number(artifact.bytes ?? 0), 0);
}

function readJsonFile(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

function writeJsonFile(path, value) {
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`, "utf8");
}

function sha256File(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function sha256String(value) {
  return createHash("sha256").update(value).digest("hex");
}

function resolveInside(root, path) {
  const resolvedRoot = resolve(root);
  const resolvedPath = resolve(resolvedRoot, normalizeBundlePath(path));
  if (resolvedPath !== resolvedRoot && !resolvedPath.startsWith(`${resolvedRoot}${sep}`)) {
    throw new Error("path escapes release bundle directory");
  }
  return resolvedPath;
}

function normalizeBundlePath(path) {
  return String(path).replaceAll("\\", "/").replace(/^\/+/, "");
}

function requiredString(value, name) {
  if (!value || typeof value !== "string") {
    throw new Error(`${name} is required`);
  }
  return value;
}

function requiredValue(value, name) {
  if (!value) {
    throw new Error(`${name} is required`);
  }
  return value;
}

function normalizeKeyId(value) {
  const keyId = requiredString(value, "keyId");
  if (!/^[a-zA-Z0-9._:-]{3,80}$/.test(keyId)) {
    throw new Error("keyId must be a safe release key identifier");
  }
  return keyId;
}

function normalizeDate(value) {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new Error("date value is invalid");
  }
  return date;
}
