import { createHash, randomBytes } from "node:crypto";
import { lstatSync } from "node:fs";
import { chmod, mkdir, open, readdir, rename, unlink } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";

const REQUIRED_KEY_CLASSES = [
  "offline-root-ca",
  "intermediate-ca",
  "acme-provisioner",
  "gateway-server",
  "gateway-client",
  "backend-server",
  "device",
  "workload",
  "hexshield-inter-service",
  "xds-credentials",
  "sds-credentials",
  "keycloak-realm-signing",
  "oidc-client-secret",
  "opa-bundle-signing",
  "deployment-signing",
  "audit-checkpoint",
  "release-signing",
  "backup-encryption",
];

const TERMINAL_FINDING_STATUSES = new Set([
  "FALSE_POSITIVE",
  "NOT_APPLICABLE",
  "ACCEPTED_RISK",
  "CLOSED",
]);

const PRODUCTION_PROVIDERS = new Set(["pkcs11", "tpm", "hsm", "external-secret-store"]);

const PROVIDERS = [
  {
    id: "development-protected-filesystem",
    classification: "IMPLEMENTED_NOT_PRODUCTION_APPROVED",
    environments: ["dev", "lab"],
    requirement: "owner-only regular files, atomic replacement, no raw value in API or evidence",
  },
  {
    id: "docker-secret",
    classification: "IMPLEMENTED_REFERENCE_ONLY",
    environments: ["dev", "lab", "production-with-approval"],
    requirement: "name-only reference, runtime mounted by orchestrator, approval required for production",
  },
  {
    id: "pkcs11",
    classification: "PRODUCTION_PROVIDER_REFERENCE_FAIL_CLOSED",
    environments: ["production"],
    requirement: "approved module, slot/token policy, scoped object handles, outage and stale-handle tests",
  },
  {
    id: "tpm",
    classification: "PRODUCTION_PROVIDER_REFERENCE_FAIL_CLOSED",
    environments: ["production"],
    requirement: "approved TPM identity, sealed key handles, scoped authorization, outage and stale-handle tests",
  },
  {
    id: "hsm",
    classification: "PRODUCTION_PROVIDER_REFERENCE_FAIL_CLOSED",
    environments: ["production"],
    requirement: "approved hardware model, firmware, policy, scoped key access, outage and rotation tests",
  },
  {
    id: "external-secret-store",
    classification: "PRODUCTION_PROVIDER_REFERENCE_FAIL_CLOSED",
    environments: ["production"],
    requirement: "approved service identity, scoped path policy, audit, versioning, outage and stale-version tests",
  },
  {
    id: "softhsm-fixture",
    classification: "TEST_FIXTURE_ONLY",
    environments: ["dev", "lab"],
    requirement: "software fixture only; never production custody approval",
  },
];

const INVENTORY = [
  key("offline-root-ca", "PKI owner", "production", "hsm", "non-extractable", "offline ceremony", "sign intermediate CA only", "5 years", "dual-control rekey window", "revoke intermediate trust", "offline escrow approved by security owner", "destructive ceremony", "security-owner"),
  key("intermediate-ca", "PKI owner", "production", "hsm", "non-extractable", "approved CA ceremony", "issue ACME/provisioner intermediates only", "1 year", "current plus next intermediate", "remove from trust bundle", "HSM-backed backup policy", "retire after trust overlap", "security-owner"),
  key("acme-provisioner", "PKI owner", "production", "hsm", "non-extractable", "approved CA provisioner setup", "ACME account and DNS-01 issuance scope", "90 days", "current plus next provisioner", "disable provisioner", "provider-native backup", "disable and destroy handle", "security-owner"),
  key("gateway-server", "gateway owner", "dev/lab/production", "sds-provider", "non-extractable in production", "certificate lifecycle request", "Envoy downstream TLS only", "60 days", "SDS current plus next", "certificate revocation and SDS withdrawal", "provider-native or protected runtime backup", "retire after last-known-good replacement", "gateway-owner"),
  key("gateway-client", "gateway owner", "dev/lab/production", "sds-provider", "non-extractable in production", "certificate lifecycle request", "xDS/SDS/backend mTLS client identity", "60 days", "SDS current plus next", "deny gateway client identity", "provider-native or protected runtime backup", "retire after overlap", "gateway-owner"),
  key("backend-server", "application owner", "dev/lab/production", "application-custody-provider", "site-policy", "backend owner issuance", "backend TLS server identity", "60 days", "backend current plus next", "deny backend identity", "application owner backup policy", "application owner destruction policy", "application-owner"),
  key("device", "device owner", "dev/lab/production", "device-custody-provider", "non-extractable where supported", "device enrollment", "device mTLS and policy claims", "site-policy", "device current plus next", "device denylist", "device owner escrow policy", "device wipe or key destruction", "device-owner"),
  key("workload", "platform owner", "dev/lab/production", "workload-identity-provider", "non-extractable where supported", "workload identity issuer", "service-to-service identity", "site-policy", "workload current plus next", "workload identity revocation", "platform backup policy", "destroy workload secret", "platform-owner"),
  key("hexshield-inter-service", "platform owner", "dev/lab/production", "docker-secret", "secret-reference-only", "deployment secret reference", "HexShield service mTLS/session secrets", "90 days", "current plus next secret reference", "remove old reference", "orchestrator secret backup policy", "delete retired secret version", "platform-owner"),
  key("xds-credentials", "gateway owner", "dev/lab/production", "sds-provider", "non-extractable in production", "gateway credential request", "authenticated xDS discovery", "60 days", "xDS current plus next", "revoke gateway client identity", "provider-native backup", "retire after ACKed replacement", "gateway-owner"),
  key("sds-credentials", "gateway owner", "dev/lab/production", "sds-provider", "non-extractable in production", "gateway credential request", "authenticated SDS stream", "60 days", "SDS current plus next", "revoke gateway client identity", "provider-native backup", "retire after ACKed replacement", "gateway-owner"),
  key("keycloak-realm-signing", "identity owner", "production", "hsm", "non-extractable", "Keycloak realm rotation ceremony", "OIDC token signing", "site-policy", "realm current plus next key", "retire realm key", "Keycloak/HSM backup policy", "destroy retired key handle", "identity-owner"),
  key("oidc-client-secret", "identity owner", "dev/lab/production", "docker-secret", "secret-reference-only", "client secret reference", "BFF token exchange", "90 days", "current plus next secret", "rotate client secret", "orchestrator secret backup policy", "delete retired secret version", "identity-owner"),
  key("opa-bundle-signing", "policy owner", "production", "hsm", "non-extractable", "policy signing ceremony", "OPA bundle signature", "180 days", "current plus next signing key", "retire signing key", "provider-native backup", "destroy retired key handle", "policy-owner"),
  key("deployment-signing", "release owner", "production", "hsm", "non-extractable", "release signing ceremony", "deployment artifact signature", "180 days", "current plus next signing key", "raise anti-rollback floor", "provider-native backup", "destroy retired key handle", "release-owner"),
  key("audit-checkpoint", "audit owner", "production", "hsm", "non-extractable", "audit checkpoint ceremony", "signed audit and restore checkpoints", "180 days", "current plus next checkpoint key", "reject stale checkpoints", "provider-native backup", "destroy retired key handle", "audit-owner"),
  key("release-signing", "release owner", "production", "hsm", "non-extractable", "release signing ceremony", "offline release attestation", "180 days", "current plus next release key", "raise release trust floor", "provider-native backup", "destroy retired key handle", "release-owner"),
  key("backup-encryption", "operations owner", "production", "external-secret-store", "non-extractable", "backup key provisioning", "backup encryption and restore authorization", "180 days", "current plus next backup key", "reject retired key version", "approved backup key escrow", "destroy retired key version", "operations-owner"),
];

export function key(classId, owner, environment, custodyProvider, extractability, creationMethod, accessPolicy, rotationInterval, overlap, revocation, backupPolicy, destructionPolicy, approvalOwner) {
  return {
    class_id: classId,
    owner,
    environment,
    custody_provider: custodyProvider,
    extractability,
    creation_method: creationMethod,
    access_policy: accessPolicy,
    rotation_interval: rotationInterval,
    overlap,
    revocation,
    backup_policy: backupPolicy,
    destruction_policy: destructionPolicy,
    approval_owner: approvalOwner,
  };
}

export function getKeyCustodyInventory() {
  return structuredClone(INVENTORY);
}

export function getCustodyProviderCatalog() {
  return structuredClone(PROVIDERS);
}

export function validateKeyCustodyInventory(inventory = INVENTORY) {
  const issues = [];
  const byClass = new Map();
  for (const item of inventory) {
    if (byClass.has(item.class_id)) {
      issues.push(`duplicate key class ${item.class_id}`);
    }
    byClass.set(item.class_id, item);
    for (const field of [
      "owner",
      "environment",
      "custody_provider",
      "extractability",
      "creation_method",
      "access_policy",
      "rotation_interval",
      "overlap",
      "revocation",
      "backup_policy",
      "destruction_policy",
      "approval_owner",
    ]) {
      if (!String(item[field] ?? "").trim()) {
        issues.push(`${item.class_id} missing ${field}`);
      }
    }
  }
  for (const required of REQUIRED_KEY_CLASSES) {
    if (!byClass.has(required)) {
      issues.push(`missing required key class ${required}`);
    }
  }
  return {
    ok: issues.length === 0,
    required_count: REQUIRED_KEY_CLASSES.length,
    inventory_count: inventory.length,
    issues,
  };
}

export function evaluateCustodyReference({
  provider,
  environment = "dev",
  path,
  secretName,
  approved = false,
  approvalReference = "",
  approvalIssuedAt = "",
  approvalReviewAt = "",
  runtimeAvailable = false,
  fixture = false,
  now = new Date(),
  expectedOwnerUid = currentProcessUid(),
  providerIdentity = "",
  expectedProviderIdentity = "",
  keyHandle = "",
  allowedKeyHandles = [],
  keyClass = "",
  expectedKeyClass = "",
  keyVersion = "",
  currentKeyVersion = "",
  allowedSecretNames = [],
  secretVersion = "",
  currentSecretVersion = "",
  auditEventRecorded = false,
  auditEventId = "",
} = {}) {
  const id = String(provider ?? "").trim();
  const providerRule = PROVIDERS.find((item) => item.id === id);
  if (!providerRule) {
    return blocked(id, "CUSTODY_PROVIDER_UNSUPPORTED");
  }

  if (id === "development-protected-filesystem") {
    if (environment === "production") {
      return blocked(id, "DEVELOPMENT_FILESYSTEM_NOT_PRODUCTION_CUSTODY");
    }
    return evaluateProtectedFile(path, { expectedOwnerUid });
  }

  if (id === "docker-secret") {
    if (!/^[a-z0-9._-]+$/i.test(String(secretName ?? ""))) {
      return blocked(id, "DOCKER_SECRET_NAME_INVALID");
    }
    if (environment === "production" && !approved) {
      return blocked(id, "PRODUCTION_SECRET_APPROVAL_REQUIRED");
    }
    if (environment === "production" && !hasUsableApprovalReference(approvalReference)) {
      return blocked(id, "PRODUCTION_APPROVAL_REFERENCE_REQUIRED");
    }
    if (environment === "production") {
      const approvalWindow = evaluateApprovalWindow({ approvalIssuedAt, approvalReviewAt, now });
      if (!approvalWindow.ok) {
        return blocked(id, approvalWindow.reason);
      }
      const secretPolicy = evaluateProductionSecretPolicy({
        secretName,
        allowedSecretNames,
        secretVersion,
        currentSecretVersion,
      });
      if (!secretPolicy.ok) {
        return blocked(id, secretPolicy.reason);
      }
      const auditEvidence = evaluateProductionAuditEvidence({ auditEventRecorded, auditEventId });
      if (!auditEvidence.ok) {
        return blocked(id, auditEvidence.reason);
      }
    }
    return {
      ok: true,
      provider: id,
      classification: environment === "production" ? "APPROVED_PRODUCTION_SECRET_REFERENCE" : "REFERENCE_VALIDATED",
      secret_name_fingerprint: safeFingerprint(secretName),
      ...(environment === "production" ? {
        secret_version_fingerprint: safeFingerprint(secretVersion),
        audit_event_fingerprint: safeFingerprint(auditEventId),
        approval_window_validated: true,
      } : {}),
      raw_secret_returned: false,
      fallback_used: false,
    };
  }

  if (id === "softhsm-fixture") {
    if (environment === "production") {
      return blocked(id, "SOFTHSM_FIXTURE_NOT_PRODUCTION_CUSTODY");
    }
    return {
      ok: fixture === true,
      provider: id,
      classification: "TEST_FIXTURE_ONLY",
      reason: fixture === true ? "SOFTHSM_FIXTURE_ACCEPTED_FOR_LOCAL_TESTS" : "SOFTHSM_FIXTURE_FLAG_REQUIRED",
      raw_secret_returned: false,
      fallback_used: false,
      production_custody_approved: false,
    };
  }

  if (PRODUCTION_PROVIDERS.has(id)) {
    if (!runtimeAvailable || !approved) {
      return blocked(id, "PRODUCTION_PROVIDER_RUNTIME_NOT_APPROVED");
    }
    if (!hasUsableApprovalReference(approvalReference)) {
      return blocked(id, "PRODUCTION_APPROVAL_REFERENCE_REQUIRED");
    }
    const approvalWindow = evaluateApprovalWindow({ approvalIssuedAt, approvalReviewAt, now });
    if (!approvalWindow.ok) {
      return blocked(id, approvalWindow.reason);
    }
    const scopePolicy = evaluateProductionScopePolicy({
      expectedProviderIdentity,
      expectedKeyClass,
      allowedKeyHandles,
      currentKeyVersion,
    });
    if (!scopePolicy.ok) {
      return blocked(id, scopePolicy.reason);
    }
    const providerIdentityResult = evaluateExpectedValue(
      providerIdentity,
      expectedProviderIdentity,
      "PRODUCTION_PROVIDER_IDENTITY_MISMATCH",
    );
    if (!providerIdentityResult.ok) {
      return blocked(id, providerIdentityResult.reason);
    }
    const keyClassResult = evaluateExpectedValue(
      keyClass,
      expectedKeyClass,
      "PRODUCTION_KEY_CLASS_UNAUTHORIZED",
    );
    if (!keyClassResult.ok) {
      return blocked(id, keyClassResult.reason);
    }
    const handleResult = evaluateAllowedKeyHandle(keyHandle, allowedKeyHandles);
    if (!handleResult.ok) {
      return blocked(id, handleResult.reason);
    }
    const versionResult = evaluateExpectedValue(
      keyVersion,
      currentKeyVersion,
      "PRODUCTION_KEY_VERSION_STALE",
    );
    if (!versionResult.ok) {
      return blocked(id, versionResult.reason);
    }
    const auditEvidence = evaluateProductionAuditEvidence({ auditEventRecorded, auditEventId });
    if (!auditEvidence.ok) {
      return blocked(id, auditEvidence.reason);
    }
    return {
      ok: true,
      provider: id,
      classification: "APPROVED_PRODUCTION_PROVIDER_REFERENCE",
      approval_reference_fingerprint: safeFingerprint(approvalReference),
      provider_identity_fingerprint: optionalFingerprint(providerIdentity),
      key_handle_fingerprint: optionalFingerprint(keyHandle),
      key_class: keyClass || null,
      key_version_fingerprint: optionalFingerprint(keyVersion),
      audit_event_fingerprint: safeFingerprint(auditEventId),
      approval_window_validated: true,
      raw_secret_returned: false,
      fallback_used: false,
    };
  }

  return blocked(id, "CUSTODY_PROVIDER_UNSUPPORTED");
}

export async function writeProtectedDevelopmentSecret({
  path,
  material,
  environment = "dev",
  expectedOwnerUid = currentProcessUid(),
  cleanupCandidatePaths = [],
} = {}) {
  if (environment === "production") {
    return blocked("development-protected-filesystem", "DEVELOPMENT_FILESYSTEM_NOT_PRODUCTION_CUSTODY");
  }
  if (!path) {
    return blocked("development-protected-filesystem", "SECRET_FILE_NOT_FOUND");
  }
  const secretMaterial = Buffer.isBuffer(material) ? material : Buffer.from(String(material ?? ""));
  if (secretMaterial.length === 0) {
    return blocked("development-protected-filesystem", "SECRET_MATERIAL_EMPTY");
  }

  const targetPath = resolve(path);
  const directory = dirname(targetPath);
  const tempPath = join(
    directory,
    `.${basename(targetPath)}.tmp-${process.pid}-${Date.now()}-${randomBytes(6).toString("hex")}`,
  );
  const existedBefore = fileExists(targetPath);
  let tempCreated = false;

  try {
    await mkdir(directory, { recursive: true, mode: 0o700 });
    const handle = await open(tempPath, "wx", 0o600);
    tempCreated = true;
    try {
      await handle.writeFile(secretMaterial);
      await handle.sync();
    } finally {
      await handle.close();
    }
    await chmod(tempPath, 0o600);
    await rename(tempPath, targetPath);
    await chmod(targetPath, 0o600);

    const validation = evaluateProtectedFile(targetPath, { expectedOwnerUid });
    if (!validation.ok) {
      return validation;
    }
    const cleanup = await cleanupSupersededDevelopmentSecrets({
      activePath: targetPath,
      candidatePaths: cleanupCandidatePaths,
      expectedOwnerUid,
    });
    return {
      ok: true,
      provider: "development-protected-filesystem",
      classification: "LOCAL_PROTECTED_FILE_ATOMIC_WRITE",
      created: !existedBefore,
      replaced: existedBefore,
      reference_fingerprint: validation.reference_fingerprint,
      mode: validation.mode,
      cleanup,
      raw_secret_returned: false,
      fallback_used: false,
    };
  } catch {
    if (tempCreated) {
      await unlink(tempPath).catch(() => {});
    }
    return blocked("development-protected-filesystem", "SECRET_ATOMIC_WRITE_FAILED");
  }
}

export async function findSupersededDevelopmentSecretCandidates(path) {
  if (!path) {
    return [];
  }
  const targetPath = resolve(path);
  const directory = dirname(targetPath);
  const targetName = basename(targetPath);
  let entries;
  try {
    entries = await readdir(directory);
  } catch {
    return [];
  }
  return entries
    .filter((entry) =>
      entry.startsWith(`.${targetName}.tmp-`) ||
      entry.startsWith(`${targetName}.tmp-`) ||
      entry.startsWith(`${targetName}.old-`) ||
      entry.startsWith(`${targetName}.retired-`)
    )
    .map((entry) => join(directory, entry));
}

export async function cleanupSupersededDevelopmentSecrets({
  activePath,
  candidatePaths = [],
  expectedOwnerUid = currentProcessUid(),
} = {}) {
  const activeResolved = activePath ? resolve(activePath) : null;
  const results = [];
  for (const candidatePath of candidatePaths) {
    if (!candidatePath) {
      continue;
    }
    const candidateResolved = resolve(candidatePath);
    if (activeResolved && candidateResolved === activeResolved) {
      results.push({
        ok: true,
        action: "skipped-active",
        reference_fingerprint: safeFingerprint(candidateResolved),
      });
      continue;
    }
    let stats;
    try {
      stats = lstatSync(candidateResolved);
    } catch {
      results.push({
        ok: true,
        action: "missing",
        reference_fingerprint: safeFingerprint(candidateResolved),
      });
      continue;
    }
    const referenceFingerprint = safeFingerprint(
      `${candidateResolved}:${stats.size}:${Math.trunc(stats.mtimeMs)}`,
    );
    const blockedResult = validateSupersededSecretForCleanup(stats, expectedOwnerUid);
    if (!blockedResult.ok) {
      results.push({
        ok: false,
        action: "blocked",
        reason: blockedResult.reason,
        reference_fingerprint: referenceFingerprint,
      });
      continue;
    }
    try {
      await unlink(candidateResolved);
      results.push({
        ok: true,
        action: "deleted",
        reference_fingerprint: referenceFingerprint,
      });
    } catch {
      results.push({
        ok: false,
        action: "blocked",
        reason: "SUPERSEDED_SECRET_DELETE_FAILED",
        reference_fingerprint: referenceFingerprint,
      });
    }
  }
  return {
    ok: results.every((result) => result.ok),
    deleted_count: results.filter((result) => result.action === "deleted").length,
    blocked_count: results.filter((result) => result.action === "blocked").length,
    missing_count: results.filter((result) => result.action === "missing").length,
    results,
  };
}

export function summarizeOpenHighSeverityFindings(findings = []) {
  const open = findings.filter((finding) =>
    ["P0_CRITICAL", "P1_HIGH"].includes(finding.severity) &&
    !TERMINAL_FINDING_STATUSES.has(finding.status)
  );
  return {
    open_high_severity_count: open.length,
    open_high_severity_findings: open.map((finding) => ({
      finding_id: finding.finding_id,
      severity: finding.severity,
      status: finding.status,
      title: finding.title,
    })),
  };
}

export function summarizeCustodyQualification({ provider_results = [], findings = [] } = {}) {
  const inventory = validateKeyCustodyInventory();
  const high = summarizeOpenHighSeverityFindings(findings);
  const providerFailures = provider_results.filter((result) => result.expected_ok !== result.result?.ok);
  const productionApprovalPresent = provider_results.some((entry) =>
    entry.result?.classification === "APPROVED_PRODUCTION_PROVIDER_REFERENCE"
  );
  const localSoftwareGatePassed = inventory.ok && providerFailures.length === 0;
  const m2ExitGatePassed = localSoftwareGatePassed &&
    productionApprovalPresent &&
    high.open_high_severity_count === 0;

  return {
    ok: localSoftwareGatePassed,
    local_software_gate_passed: localSoftwareGatePassed,
    m2_exit_gate_passed: m2ExitGatePassed,
    m2_exit_status: m2ExitGatePassed ? "PASSED" : "BLOCKED_EXTERNAL",
    production_custody_approval_present: productionApprovalPresent,
    production_ready_claimed: false,
    qa_full_claimed: false,
    inventory,
    provider_failures: providerFailures.map((entry) => entry.id),
    ...high,
  };
}

function evaluateProtectedFile(path, { expectedOwnerUid = currentProcessUid() } = {}) {
  if (!path) {
    return blocked("development-protected-filesystem", "SECRET_FILE_NOT_FOUND");
  }
  let stats;
  try {
    stats = lstatSync(path);
  } catch {
    return blocked("development-protected-filesystem", "SECRET_FILE_NOT_FOUND");
  }
  if (stats.isSymbolicLink()) {
    return blocked("development-protected-filesystem", "SECRET_FILE_SYMLINK_FORBIDDEN");
  }
  if (!stats.isFile()) {
    return blocked("development-protected-filesystem", "SECRET_FILE_NOT_REGULAR");
  }
  if ((stats.mode & 0o077) !== 0) {
    return blocked("development-protected-filesystem", "SECRET_FILE_PERMISSIONS_TOO_BROAD");
  }
  if (Number.isInteger(expectedOwnerUid) && stats.uid !== expectedOwnerUid) {
    return blocked("development-protected-filesystem", "SECRET_FILE_OWNER_INVALID");
  }
  return {
    ok: true,
    provider: "development-protected-filesystem",
    classification: "LOCAL_PROTECTED_FILE",
    reference_fingerprint: safeFingerprint(`${resolve(path)}:${stats.size}:${Math.trunc(stats.mtimeMs)}`),
    mode: (stats.mode & 0o777).toString(8).padStart(3, "0"),
    raw_secret_returned: false,
    fallback_used: false,
  };
}

function blocked(provider, reason) {
  return {
    ok: false,
    provider,
    reason,
    raw_secret_returned: false,
    fallback_used: false,
  };
}

function fileExists(path) {
  try {
    lstatSync(path);
    return true;
  } catch {
    return false;
  }
}

function validateSupersededSecretForCleanup(stats, expectedOwnerUid) {
  if (stats.isSymbolicLink()) {
    return { ok: false, reason: "SUPERSEDED_SECRET_SYMLINK_FORBIDDEN" };
  }
  if (!stats.isFile()) {
    return { ok: false, reason: "SUPERSEDED_SECRET_NOT_REGULAR" };
  }
  if ((stats.mode & 0o077) !== 0) {
    return { ok: false, reason: "SUPERSEDED_SECRET_PERMISSIONS_TOO_BROAD" };
  }
  if (Number.isInteger(expectedOwnerUid) && stats.uid !== expectedOwnerUid) {
    return { ok: false, reason: "SUPERSEDED_SECRET_OWNER_INVALID" };
  }
  return { ok: true };
}

function safeFingerprint(value) {
  return `sha256:${createHash("sha256").update(String(value)).digest("hex").slice(0, 16)}`;
}

function currentProcessUid() {
  return typeof process.getuid === "function" ? process.getuid() : null;
}

function evaluateExpectedValue(actual, expected, reason) {
  const expectedValue = String(expected ?? "").trim();
  if (!expectedValue) {
    return { ok: true };
  }
  return String(actual ?? "").trim() === expectedValue
    ? { ok: true }
    : { ok: false, reason };
}

function evaluateProductionScopePolicy({
  expectedProviderIdentity,
  expectedKeyClass,
  allowedKeyHandles,
  currentKeyVersion,
}) {
  if (!String(expectedProviderIdentity ?? "").trim()) {
    return { ok: false, reason: "PRODUCTION_PROVIDER_IDENTITY_POLICY_REQUIRED" };
  }
  if (!String(expectedKeyClass ?? "").trim()) {
    return { ok: false, reason: "PRODUCTION_KEY_CLASS_POLICY_REQUIRED" };
  }
  const allowed = Array.isArray(allowedKeyHandles)
    ? allowedKeyHandles.map((value) => String(value ?? "").trim()).filter(Boolean)
    : [];
  if (allowed.length === 0) {
    return { ok: false, reason: "PRODUCTION_KEY_HANDLE_POLICY_REQUIRED" };
  }
  if (!String(currentKeyVersion ?? "").trim()) {
    return { ok: false, reason: "PRODUCTION_KEY_VERSION_POLICY_REQUIRED" };
  }
  return { ok: true };
}

function evaluateAllowedKeyHandle(keyHandle, allowedKeyHandles) {
  const allowed = Array.isArray(allowedKeyHandles)
    ? allowedKeyHandles.map((value) => String(value ?? "").trim()).filter(Boolean)
    : [];
  if (allowed.length === 0) {
    return { ok: true };
  }
  const handle = String(keyHandle ?? "").trim();
  return handle && allowed.includes(handle)
    ? { ok: true }
    : { ok: false, reason: "PRODUCTION_KEY_HANDLE_UNAUTHORIZED" };
}

function evaluateProductionSecretPolicy({
  secretName,
  allowedSecretNames,
  secretVersion,
  currentSecretVersion,
}) {
  const allowed = Array.isArray(allowedSecretNames)
    ? allowedSecretNames.map((value) => String(value ?? "").trim()).filter(Boolean)
    : [];
  if (allowed.length === 0) {
    return { ok: false, reason: "PRODUCTION_SECRET_NAME_POLICY_REQUIRED" };
  }
  const name = String(secretName ?? "").trim();
  if (!name || !allowed.includes(name)) {
    return { ok: false, reason: "PRODUCTION_SECRET_NAME_UNAUTHORIZED" };
  }
  if (!String(currentSecretVersion ?? "").trim()) {
    return { ok: false, reason: "PRODUCTION_SECRET_VERSION_POLICY_REQUIRED" };
  }
  return String(secretVersion ?? "").trim() === String(currentSecretVersion ?? "").trim()
    ? { ok: true }
    : { ok: false, reason: "PRODUCTION_SECRET_VERSION_STALE" };
}

function evaluateProductionAuditEvidence({ auditEventRecorded, auditEventId }) {
  if (auditEventRecorded !== true) {
    return { ok: false, reason: "PRODUCTION_CUSTODY_AUDIT_EVENT_REQUIRED" };
  }
  if (!hasUsableApprovalReference(auditEventId)) {
    return { ok: false, reason: "PRODUCTION_CUSTODY_AUDIT_REFERENCE_REQUIRED" };
  }
  return { ok: true };
}

function evaluateApprovalWindow({ approvalIssuedAt, approvalReviewAt, now }) {
  const issuedAtText = String(approvalIssuedAt ?? "").trim();
  const reviewAtText = String(approvalReviewAt ?? "").trim();
  if (!issuedAtText || !reviewAtText) {
    return { ok: false, reason: "PRODUCTION_APPROVAL_DATES_REQUIRED" };
  }
  if (!isIsoTimestampWithZone(issuedAtText) || !isIsoTimestampWithZone(reviewAtText)) {
    return { ok: false, reason: "PRODUCTION_APPROVAL_DATE_INVALID" };
  }

  const issuedAt = Date.parse(issuedAtText);
  const reviewAt = Date.parse(reviewAtText);
  const observedNow = now instanceof Date ? now.getTime() : Date.parse(now);
  if (!Number.isFinite(issuedAt) || !Number.isFinite(reviewAt) || !Number.isFinite(observedNow)) {
    return { ok: false, reason: "PRODUCTION_APPROVAL_DATE_INVALID" };
  }
  if (issuedAt > observedNow) {
    return { ok: false, reason: "PRODUCTION_APPROVAL_ISSUED_IN_FUTURE" };
  }
  if (reviewAt <= issuedAt) {
    return { ok: false, reason: "PRODUCTION_APPROVAL_REVIEW_NOT_AFTER_ISSUE" };
  }
  if (reviewAt <= observedNow) {
    return { ok: false, reason: "PRODUCTION_APPROVAL_EXPIRED" };
  }
  return { ok: true };
}

function isIsoTimestampWithZone(value) {
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?(?:Z|[+-]\d{2}:\d{2})$/.test(value);
}

function hasUsableApprovalReference(value) {
  const text = String(value ?? "").trim();
  return text !== "" && text !== "PENDING_HUMAN_APPROVAL";
}

function optionalFingerprint(value) {
  const text = String(value ?? "").trim();
  return text ? safeFingerprint(text) : null;
}
