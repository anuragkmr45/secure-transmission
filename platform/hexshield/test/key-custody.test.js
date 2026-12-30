import test from "node:test";
import assert from "node:assert/strict";
import { access, mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  findSupersededDevelopmentSecretCandidates,
  writeProtectedDevelopmentSecret,
  evaluateCustodyReference,
  getCustodyProviderCatalog,
  getKeyCustodyInventory,
  summarizeCustodyQualification,
  validateKeyCustodyInventory,
} from "../internal/custody/key-custody.js";

const APPROVAL_ISSUED_AT = "2026-08-01T00:00:00Z";
const APPROVAL_REVIEW_AT = "2099-08-01T00:00:00Z";
const APPROVAL_NOW = new Date("2026-08-06T00:00:00Z");

test("key custody inventory covers all required HexShield key classes", () => {
  const inventory = getKeyCustodyInventory();
  const validation = validateKeyCustodyInventory(inventory);
  assert.equal(validation.ok, true);
  assert.equal(validation.required_count, 18);
  assert.equal(validation.inventory_count, 18);
  assert.equal(new Set(inventory.map((item) => item.class_id)).size, inventory.length);
});

test("custody provider catalog includes development, Docker, production, and fixture providers", () => {
  const providerIds = getCustodyProviderCatalog().map((provider) => provider.id);
  for (const required of [
    "development-protected-filesystem",
    "docker-secret",
    "pkcs11",
    "tpm",
    "hsm",
    "external-secret-store",
    "softhsm-fixture",
  ]) {
    assert.equal(providerIds.includes(required), true);
  }
});

test("development protected filesystem accepts owner-only files and rejects broad files", async () => {
  const tempDir = await mkdtemp(join(tmpdir(), "hexshield-custody-test-"));
  try {
    const protectedPath = join(tempDir, "protected");
    const broadPath = join(tempDir, "broad");
    const symlinkPath = join(tempDir, "linked");
    await writeFile(protectedPath, "safe-local-fixture\n", { mode: 0o600 });
    await writeFile(broadPath, "unsafe-local-fixture\n", { mode: 0o644 });
    await symlink(protectedPath, symlinkPath);

    const accepted = evaluateCustodyReference({
      provider: "development-protected-filesystem",
      environment: "lab",
      path: protectedPath,
    });
    assert.equal(accepted.ok, true);
    assert.equal(accepted.raw_secret_returned, false);
    assert.match(accepted.reference_fingerprint, /^sha256:[a-f0-9]{16}$/);
    assert.doesNotMatch(JSON.stringify(accepted), /safe-local-fixture/);

    const rejected = evaluateCustodyReference({
      provider: "development-protected-filesystem",
      environment: "lab",
      path: broadPath,
    });
    assert.equal(rejected.ok, false);
    assert.equal(rejected.reason, "SECRET_FILE_PERMISSIONS_TOO_BROAD");

    const linked = evaluateCustodyReference({
      provider: "development-protected-filesystem",
      environment: "lab",
      path: symlinkPath,
    });
    assert.equal(linked.ok, false);
    assert.equal(linked.reason, "SECRET_FILE_SYMLINK_FORBIDDEN");

    if (typeof process.getuid === "function") {
      const wrongOwner = evaluateCustodyReference({
        provider: "development-protected-filesystem",
        environment: "lab",
        path: protectedPath,
        expectedOwnerUid: process.getuid() + 1,
      });
      assert.equal(wrongOwner.ok, false);
      assert.equal(wrongOwner.reason, "SECRET_FILE_OWNER_INVALID");
    }
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

test("development protected filesystem writes atomically and cleans disposable superseded secrets", async () => {
  const tempDir = await mkdtemp(join(tmpdir(), "hexshield-custody-write-"));
  try {
    const targetPath = join(tempDir, "protected-secret");
    const oldTempPath = join(tempDir, ".protected-secret.tmp-leftover");
    const broadTempPath = join(tempDir, "protected-secret.tmp-broad");
    await writeFile(oldTempPath, "old-disposable-material\n", { mode: 0o600 });
    await writeFile(broadTempPath, "broad-disposable-material\n", { mode: 0o644 });

    const candidates = await findSupersededDevelopmentSecretCandidates(targetPath);
    assert.equal(candidates.includes(oldTempPath), true);
    assert.equal(candidates.includes(broadTempPath), true);

    const result = await writeProtectedDevelopmentSecret({
      path: targetPath,
      material: "new-secret-material\n",
      environment: "lab",
      cleanupCandidatePaths: candidates,
    });
    assert.equal(result.ok, true);
    assert.equal(result.classification, "LOCAL_PROTECTED_FILE_ATOMIC_WRITE");
    assert.equal(result.created, true);
    assert.equal(result.replaced, false);
    assert.equal(result.cleanup.deleted_count, 1);
    assert.equal(result.cleanup.blocked_count, 1);
    assert.equal(await readFile(targetPath, "utf8"), "new-secret-material\n");
    assert.equal((await stat(targetPath)).mode & 0o077, 0);
    await assert.rejects(access(oldTempPath), /ENOENT/);
    assert.equal((await stat(broadTempPath)).mode & 0o777, 0o644);
    assert.doesNotMatch(
      JSON.stringify(result),
      /new-secret-material|old-disposable-material|broad-disposable-material/,
    );

    const rotated = await writeProtectedDevelopmentSecret({
      path: targetPath,
      material: "rotated-secret-material\n",
      environment: "lab",
    });
    assert.equal(rotated.ok, true);
    assert.equal(rotated.created, false);
    assert.equal(rotated.replaced, true);
    assert.equal(await readFile(targetPath, "utf8"), "rotated-secret-material\n");

    const production = await writeProtectedDevelopmentSecret({
      path: join(tempDir, "production-blocked"),
      material: "must-not-write",
      environment: "production",
    });
    assert.equal(production.ok, false);
    assert.equal(production.reason, "DEVELOPMENT_FILESYSTEM_NOT_PRODUCTION_CUSTODY");
    await assert.rejects(access(join(tempDir, "production-blocked")), /ENOENT/);
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

test("production providers fail closed without approved runtime evidence", () => {
  for (const provider of ["pkcs11", "tpm", "hsm", "external-secret-store"]) {
    const result = evaluateCustodyReference({ provider, environment: "production" });
    assert.equal(result.ok, false);
    assert.equal(result.reason, "PRODUCTION_PROVIDER_RUNTIME_NOT_APPROVED");
    assert.equal(result.fallback_used, false);
  }

  const devInProd = evaluateCustodyReference({
    provider: "development-protected-filesystem",
    environment: "production",
    path: "/tmp/not-used",
  });
  assert.equal(devInProd.ok, false);
  assert.equal(devInProd.reason, "DEVELOPMENT_FILESYSTEM_NOT_PRODUCTION_CUSTODY");
});

test("production providers enforce identity handle class and version policy", () => {
  const accepted = evaluateCustodyReference({
    provider: "hsm",
    environment: "production",
    approved: true,
    approvalReference: "CAB-2026-HSM-001",
    approvalIssuedAt: APPROVAL_ISSUED_AT,
    approvalReviewAt: APPROVAL_REVIEW_AT,
    now: APPROVAL_NOW,
    runtimeAvailable: true,
    providerIdentity: "hsm-cluster-a",
    expectedProviderIdentity: "hsm-cluster-a",
    keyHandle: "hsm://partition-a/release-signing/current",
    allowedKeyHandles: ["hsm://partition-a/release-signing/current"],
    keyClass: "release-signing",
    expectedKeyClass: "release-signing",
    keyVersion: "release-signing-v3",
    currentKeyVersion: "release-signing-v3",
    auditEventRecorded: true,
    auditEventId: "audit-custody-release-signing-v3",
  });
  assert.equal(accepted.ok, true);
  assert.equal(accepted.classification, "APPROVED_PRODUCTION_PROVIDER_REFERENCE");
  assert.equal(accepted.approval_window_validated, true);
  assert.match(accepted.provider_identity_fingerprint, /^sha256:[a-f0-9]{16}$/);
  assert.match(accepted.key_handle_fingerprint, /^sha256:[a-f0-9]{16}$/);
  assert.match(accepted.key_version_fingerprint, /^sha256:[a-f0-9]{16}$/);
  assert.match(accepted.audit_event_fingerprint, /^sha256:[a-f0-9]{16}$/);
  assert.doesNotMatch(JSON.stringify(accepted), /CAB-2026-HSM-001|hsm-cluster-a|partition-a|release-signing-v3|audit-custody-release-signing-v3/);

  const missingScopePolicy = evaluateCustodyReference({
    provider: "hsm",
    environment: "production",
    approved: true,
    approvalReference: "CAB-2026-HSM-001",
    approvalIssuedAt: APPROVAL_ISSUED_AT,
    approvalReviewAt: APPROVAL_REVIEW_AT,
    now: APPROVAL_NOW,
    runtimeAvailable: true,
  });
  assert.equal(missingScopePolicy.ok, false);
  assert.equal(missingScopePolicy.reason, "PRODUCTION_PROVIDER_IDENTITY_POLICY_REQUIRED");

  const wrongIdentity = evaluateCustodyReference({
    provider: "hsm",
    environment: "production",
    approved: true,
    approvalReference: "CAB-2026-HSM-001",
    approvalIssuedAt: APPROVAL_ISSUED_AT,
    approvalReviewAt: APPROVAL_REVIEW_AT,
    now: APPROVAL_NOW,
    runtimeAvailable: true,
    providerIdentity: "hsm-cluster-b",
    expectedProviderIdentity: "hsm-cluster-a",
    keyHandle: "hsm://partition-a/release-signing/current",
    allowedKeyHandles: ["hsm://partition-a/release-signing/current"],
    keyClass: "release-signing",
    expectedKeyClass: "release-signing",
    keyVersion: "release-signing-v3",
    currentKeyVersion: "release-signing-v3",
  });
  assert.equal(wrongIdentity.ok, false);
  assert.equal(wrongIdentity.reason, "PRODUCTION_PROVIDER_IDENTITY_MISMATCH");

  const wrongHandle = evaluateCustodyReference({
    provider: "hsm",
    environment: "production",
    approved: true,
    approvalReference: "CAB-2026-HSM-001",
    approvalIssuedAt: APPROVAL_ISSUED_AT,
    approvalReviewAt: APPROVAL_REVIEW_AT,
    now: APPROVAL_NOW,
    runtimeAvailable: true,
    providerIdentity: "hsm-cluster-a",
    expectedProviderIdentity: "hsm-cluster-a",
    keyHandle: "hsm://partition-a/wrong/current",
    allowedKeyHandles: ["hsm://partition-a/release-signing/current"],
    keyClass: "release-signing",
    expectedKeyClass: "release-signing",
    keyVersion: "release-signing-v3",
    currentKeyVersion: "release-signing-v3",
  });
  assert.equal(wrongHandle.ok, false);
  assert.equal(wrongHandle.reason, "PRODUCTION_KEY_HANDLE_UNAUTHORIZED");
  assert.doesNotMatch(JSON.stringify(wrongHandle), /partition-a|wrong/);

  const wrongClass = evaluateCustodyReference({
    provider: "hsm",
    environment: "production",
    approved: true,
    approvalReference: "CAB-2026-HSM-001",
    approvalIssuedAt: APPROVAL_ISSUED_AT,
    approvalReviewAt: APPROVAL_REVIEW_AT,
    now: APPROVAL_NOW,
    runtimeAvailable: true,
    providerIdentity: "hsm-cluster-a",
    expectedProviderIdentity: "hsm-cluster-a",
    keyHandle: "hsm://partition-a/release-signing/current",
    allowedKeyHandles: ["hsm://partition-a/release-signing/current"],
    keyClass: "deployment-signing",
    expectedKeyClass: "release-signing",
    keyVersion: "release-signing-v3",
    currentKeyVersion: "release-signing-v3",
  });
  assert.equal(wrongClass.ok, false);
  assert.equal(wrongClass.reason, "PRODUCTION_KEY_CLASS_UNAUTHORIZED");

  const staleVersion = evaluateCustodyReference({
    provider: "external-secret-store",
    environment: "production",
    approved: true,
    approvalReference: "CAB-2026-EXT-001",
    approvalIssuedAt: APPROVAL_ISSUED_AT,
    approvalReviewAt: APPROVAL_REVIEW_AT,
    now: APPROVAL_NOW,
    runtimeAvailable: true,
    providerIdentity: "external-secrets-prod-a",
    expectedProviderIdentity: "external-secrets-prod-a",
    keyHandle: "external-secret-store://prod/backup-key/current",
    allowedKeyHandles: ["external-secret-store://prod/backup-key/current"],
    keyClass: "backup-encryption",
    expectedKeyClass: "backup-encryption",
    keyVersion: "backup-key-v1",
    currentKeyVersion: "backup-key-v2",
    auditEventRecorded: true,
    auditEventId: "audit-custody-backup-key-v1",
  });
  assert.equal(staleVersion.ok, false);
  assert.equal(staleVersion.reason, "PRODUCTION_KEY_VERSION_STALE");

  const missingAuditEvent = evaluateCustodyReference({
    provider: "hsm",
    environment: "production",
    approved: true,
    approvalReference: "CAB-2026-HSM-001",
    approvalIssuedAt: APPROVAL_ISSUED_AT,
    approvalReviewAt: APPROVAL_REVIEW_AT,
    now: APPROVAL_NOW,
    runtimeAvailable: true,
    providerIdentity: "hsm-cluster-a",
    expectedProviderIdentity: "hsm-cluster-a",
    keyHandle: "hsm://partition-a/release-signing/current",
    allowedKeyHandles: ["hsm://partition-a/release-signing/current"],
    keyClass: "release-signing",
    expectedKeyClass: "release-signing",
    keyVersion: "release-signing-v3",
    currentKeyVersion: "release-signing-v3",
  });
  assert.equal(missingAuditEvent.ok, false);
  assert.equal(missingAuditEvent.reason, "PRODUCTION_CUSTODY_AUDIT_EVENT_REQUIRED");

  const missingAuditReference = evaluateCustodyReference({
    provider: "hsm",
    environment: "production",
    approved: true,
    approvalReference: "CAB-2026-HSM-001",
    approvalIssuedAt: APPROVAL_ISSUED_AT,
    approvalReviewAt: APPROVAL_REVIEW_AT,
    now: APPROVAL_NOW,
    runtimeAvailable: true,
    providerIdentity: "hsm-cluster-a",
    expectedProviderIdentity: "hsm-cluster-a",
    keyHandle: "hsm://partition-a/release-signing/current",
    allowedKeyHandles: ["hsm://partition-a/release-signing/current"],
    keyClass: "release-signing",
    expectedKeyClass: "release-signing",
    keyVersion: "release-signing-v3",
    currentKeyVersion: "release-signing-v3",
    auditEventRecorded: true,
    auditEventId: "PENDING_HUMAN_APPROVAL",
  });
  assert.equal(missingAuditReference.ok, false);
  assert.equal(missingAuditReference.reason, "PRODUCTION_CUSTODY_AUDIT_REFERENCE_REQUIRED");
});

test("production Docker secret references require scoped name and version policy", () => {
  const accepted = evaluateCustodyReference({
    provider: "docker-secret",
    environment: "production",
    approved: true,
    approvalReference: "CAB-2026-SECRET-001",
    approvalIssuedAt: APPROVAL_ISSUED_AT,
    approvalReviewAt: APPROVAL_REVIEW_AT,
    now: APPROVAL_NOW,
    secretName: "hexshield-client-secret-current",
    allowedSecretNames: ["hexshield-client-secret-current"],
    secretVersion: "oidc-client-secret-v2",
    currentSecretVersion: "oidc-client-secret-v2",
    auditEventRecorded: true,
    auditEventId: "audit-custody-oidc-secret-v2",
  });
  assert.equal(accepted.ok, true);
  assert.equal(accepted.classification, "APPROVED_PRODUCTION_SECRET_REFERENCE");
  assert.equal(accepted.approval_window_validated, true);
  assert.match(accepted.secret_name_fingerprint, /^sha256:[a-f0-9]{16}$/);
  assert.match(accepted.secret_version_fingerprint, /^sha256:[a-f0-9]{16}$/);
  assert.match(accepted.audit_event_fingerprint, /^sha256:[a-f0-9]{16}$/);
  assert.doesNotMatch(JSON.stringify(accepted), /CAB-2026-SECRET-001|hexshield-client-secret-current|oidc-client-secret-v2|audit-custody-oidc-secret-v2/);

  const missingPolicy = evaluateCustodyReference({
    provider: "docker-secret",
    environment: "production",
    approved: true,
    approvalReference: "CAB-2026-SECRET-001",
    approvalIssuedAt: APPROVAL_ISSUED_AT,
    approvalReviewAt: APPROVAL_REVIEW_AT,
    now: APPROVAL_NOW,
    secretName: "hexshield-client-secret-current",
  });
  assert.equal(missingPolicy.ok, false);
  assert.equal(missingPolicy.reason, "PRODUCTION_SECRET_NAME_POLICY_REQUIRED");

  const wrongSecret = evaluateCustodyReference({
    provider: "docker-secret",
    environment: "production",
    approved: true,
    approvalReference: "CAB-2026-SECRET-001",
    approvalIssuedAt: APPROVAL_ISSUED_AT,
    approvalReviewAt: APPROVAL_REVIEW_AT,
    now: APPROVAL_NOW,
    secretName: "hexshield-client-secret-wrong",
    allowedSecretNames: ["hexshield-client-secret-current"],
    secretVersion: "oidc-client-secret-v2",
    currentSecretVersion: "oidc-client-secret-v2",
  });
  assert.equal(wrongSecret.ok, false);
  assert.equal(wrongSecret.reason, "PRODUCTION_SECRET_NAME_UNAUTHORIZED");
  assert.doesNotMatch(JSON.stringify(wrongSecret), /hexshield-client-secret-wrong|hexshield-client-secret-current/);

  const staleVersion = evaluateCustodyReference({
    provider: "docker-secret",
    environment: "production",
    approved: true,
    approvalReference: "CAB-2026-SECRET-001",
    approvalIssuedAt: APPROVAL_ISSUED_AT,
    approvalReviewAt: APPROVAL_REVIEW_AT,
    now: APPROVAL_NOW,
    secretName: "hexshield-client-secret-current",
    allowedSecretNames: ["hexshield-client-secret-current"],
    secretVersion: "oidc-client-secret-v1",
    currentSecretVersion: "oidc-client-secret-v2",
    auditEventRecorded: true,
    auditEventId: "audit-custody-oidc-secret-v1",
  });
  assert.equal(staleVersion.ok, false);
  assert.equal(staleVersion.reason, "PRODUCTION_SECRET_VERSION_STALE");
  assert.doesNotMatch(JSON.stringify(staleVersion), /oidc-client-secret-v1|oidc-client-secret-v2/);

  const missingAuditEvent = evaluateCustodyReference({
    provider: "docker-secret",
    environment: "production",
    approved: true,
    approvalReference: "CAB-2026-SECRET-001",
    approvalIssuedAt: APPROVAL_ISSUED_AT,
    approvalReviewAt: APPROVAL_REVIEW_AT,
    now: APPROVAL_NOW,
    secretName: "hexshield-client-secret-current",
    allowedSecretNames: ["hexshield-client-secret-current"],
    secretVersion: "oidc-client-secret-v2",
    currentSecretVersion: "oidc-client-secret-v2",
  });
  assert.equal(missingAuditEvent.ok, false);
  assert.equal(missingAuditEvent.reason, "PRODUCTION_CUSTODY_AUDIT_EVENT_REQUIRED");
});

test("production custody approval windows are required and must be fresh", () => {
  const placeholderProductionProvider = evaluateCustodyReference({
    provider: "hsm",
    environment: "production",
    approved: true,
    approvalReference: "PENDING_HUMAN_APPROVAL",
    approvalIssuedAt: APPROVAL_ISSUED_AT,
    approvalReviewAt: APPROVAL_REVIEW_AT,
    now: APPROVAL_NOW,
    runtimeAvailable: true,
  });
  assert.equal(placeholderProductionProvider.ok, false);
  assert.equal(placeholderProductionProvider.reason, "PRODUCTION_APPROVAL_REFERENCE_REQUIRED");
  assert.doesNotMatch(JSON.stringify(placeholderProductionProvider), /PENDING_HUMAN_APPROVAL/);

  const placeholderDockerSecret = evaluateCustodyReference({
    provider: "docker-secret",
    environment: "production",
    approved: true,
    approvalReference: "PENDING_HUMAN_APPROVAL",
    approvalIssuedAt: APPROVAL_ISSUED_AT,
    approvalReviewAt: APPROVAL_REVIEW_AT,
    now: APPROVAL_NOW,
    secretName: "hexshield-client-secret-next",
  });
  assert.equal(placeholderDockerSecret.ok, false);
  assert.equal(placeholderDockerSecret.reason, "PRODUCTION_APPROVAL_REFERENCE_REQUIRED");
  assert.doesNotMatch(JSON.stringify(placeholderDockerSecret), /PENDING_HUMAN_APPROVAL/);

  const missingDates = evaluateCustodyReference({
    provider: "hsm",
    environment: "production",
    approved: true,
    approvalReference: "CAB-2026-HSM-001",
    runtimeAvailable: true,
  });
  assert.equal(missingDates.ok, false);
  assert.equal(missingDates.reason, "PRODUCTION_APPROVAL_DATES_REQUIRED");

  const expired = evaluateCustodyReference({
    provider: "hsm",
    environment: "production",
    approved: true,
    approvalReference: "CAB-2026-HSM-001",
    approvalIssuedAt: "2026-01-01T00:00:00Z",
    approvalReviewAt: "2026-02-01T00:00:00Z",
    now: new Date("2026-08-06T00:00:00Z"),
    runtimeAvailable: true,
  });
  assert.equal(expired.ok, false);
  assert.equal(expired.reason, "PRODUCTION_APPROVAL_EXPIRED");

  const futureIssued = evaluateCustodyReference({
    provider: "docker-secret",
    environment: "production",
    approved: true,
    approvalReference: "CAB-2026-SECRET-001",
    approvalIssuedAt: "2099-01-01T00:00:00Z",
    approvalReviewAt: "2099-02-01T00:00:00Z",
    now: APPROVAL_NOW,
    secretName: "hexshield-client-secret-next",
  });
  assert.equal(futureIssued.ok, false);
  assert.equal(futureIssued.reason, "PRODUCTION_APPROVAL_ISSUED_IN_FUTURE");
});

test("SoftHSM fixture is local evidence only and cannot approve production custody", () => {
  const fixture = evaluateCustodyReference({
    provider: "softhsm-fixture",
    environment: "lab",
    fixture: true,
  });
  assert.equal(fixture.ok, true);
  assert.equal(fixture.classification, "TEST_FIXTURE_ONLY");
  assert.equal(fixture.production_custody_approved, false);

  const production = evaluateCustodyReference({
    provider: "softhsm-fixture",
    environment: "production",
    fixture: true,
  });
  assert.equal(production.ok, false);
  assert.equal(production.reason, "SOFTHSM_FIXTURE_NOT_PRODUCTION_CUSTODY");
});

test("M2 qualification summary stays blocked while open P1 findings or production approval are absent", () => {
  const providerResults = [
    {
      id: "local-positive",
      expected_ok: true,
      result: {
        ok: true,
        classification: "LOCAL_PROTECTED_FILE",
      },
    },
    {
      id: "production-provider-expected-block",
      expected_ok: false,
      result: {
        ok: false,
        reason: "PRODUCTION_PROVIDER_RUNTIME_NOT_APPROVED",
      },
    },
  ];
  const summary = summarizeCustodyQualification({
    provider_results: providerResults,
    findings: [
      {
        finding_id: "HS-SEC-0012",
        severity: "P1_HIGH",
        status: "REPRODUCING",
        title: "cross-read custody risk",
      },
    ],
  });
  assert.equal(summary.ok, true);
  assert.equal(summary.local_software_gate_passed, true);
  assert.equal(summary.m2_exit_gate_passed, false);
  assert.equal(summary.open_high_severity_count, 1);
  assert.equal(summary.production_custody_approval_present, false);
});
