#!/usr/bin/env node
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  evaluateCustodyReference,
  getCustodyProviderCatalog,
  getKeyCustodyInventory,
  summarizeCustodyQualification,
} from "../../internal/custody/key-custody.js";
import { redactObject } from "../../internal/logging/redaction.js";
import { resolveRepoInputPath } from "./repo-paths.mjs";

const tempDir = await mkdtemp(join(tmpdir(), "hexshield-key-custody-"));
const approvalIssuedAt = "2026-08-01T00:00:00Z";
const approvalReviewAt = "2099-08-01T00:00:00Z";
const approvalNow = new Date("2026-08-06T00:00:00Z");
const approvalPath = resolveRepoInputPath(
  process.env.HEXSHIELD_KEY_CUSTODY_APPROVAL_PATH ?? "evidence/approvals/key-custody-approval.json",
  "Key custody approval input",
);

try {
  const protectedPath = join(tempDir, "local-key-reference");
  const broadPath = join(tempDir, "broad-key-reference");
  await writeFile(protectedPath, "local-test-material\n", { mode: 0o600 });
  await writeFile(broadPath, "broad-test-material\n", { mode: 0o644 });

  const providerResults = [
    {
      id: "development-protected-filesystem accepts owner-only local file",
      expected_ok: true,
      result: evaluateCustodyReference({
        provider: "development-protected-filesystem",
        environment: "lab",
        path: protectedPath,
      }),
    },
    {
      id: "development-protected-filesystem rejects broad permissions",
      expected_ok: false,
      result: evaluateCustodyReference({
        provider: "development-protected-filesystem",
        environment: "lab",
        path: broadPath,
      }),
    },
    {
      id: "development-protected-filesystem rejects production custody",
      expected_ok: false,
      result: evaluateCustodyReference({
        provider: "development-protected-filesystem",
        environment: "production",
        path: protectedPath,
      }),
    },
    {
      id: "docker-secret reference validates name without reading value",
      expected_ok: true,
      result: evaluateCustodyReference({
        provider: "docker-secret",
        environment: "lab",
        secretName: "hexshield-client-secret-next",
      }),
    },
    {
      id: "docker-secret production reference rejects missing scope policy",
      expected_ok: false,
      result: evaluateCustodyReference({
        provider: "docker-secret",
        environment: "production",
        approved: true,
        approvalReference: "CAB-2026-SECRET-LOCAL-REFERENCE",
        approvalIssuedAt,
        approvalReviewAt,
        now: approvalNow,
        secretName: "hexshield-client-secret-next",
      }),
    },
    {
      id: "docker-secret production reference rejects missing custody audit event",
      expected_ok: false,
      result: evaluateCustodyReference({
        provider: "docker-secret",
        environment: "production",
        approved: true,
        approvalReference: "CAB-2026-SECRET-LOCAL-REFERENCE",
        approvalIssuedAt,
        approvalReviewAt,
        now: approvalNow,
        secretName: "hexshield-client-secret-next",
        allowedSecretNames: ["hexshield-client-secret-next"],
        secretVersion: "oidc-client-secret-v2",
        currentSecretVersion: "oidc-client-secret-v2",
      }),
    },
    {
      id: "pkcs11 production provider fails closed without approval",
      expected_ok: false,
      result: evaluateCustodyReference({ provider: "pkcs11", environment: "production" }),
    },
    {
      id: "tpm production provider fails closed without approval",
      expected_ok: false,
      result: evaluateCustodyReference({ provider: "tpm", environment: "production" }),
    },
    {
      id: "hsm production provider fails closed without approval",
      expected_ok: false,
      result: evaluateCustodyReference({ provider: "hsm", environment: "production" }),
    },
    {
      id: "hsm production provider rejects wrong provider identity",
      expected_ok: false,
      result: evaluateCustodyReference({
        provider: "hsm",
        environment: "production",
        approved: true,
        approvalReference: "CAB-2026-HSM-LOCAL-REFERENCE",
        approvalIssuedAt,
        approvalReviewAt,
        now: approvalNow,
        runtimeAvailable: true,
        providerIdentity: "hsm-cluster-b",
        expectedProviderIdentity: "hsm-cluster-a",
        keyHandle: "hsm://partition-a/audit-checkpoint/current",
        allowedKeyHandles: ["hsm://partition-a/audit-checkpoint/current"],
        keyClass: "audit-checkpoint",
        expectedKeyClass: "audit-checkpoint",
        keyVersion: "audit-checkpoint-v3",
        currentKeyVersion: "audit-checkpoint-v3",
      }),
    },
    {
      id: "hsm production provider rejects missing scope policy",
      expected_ok: false,
      result: evaluateCustodyReference({
        provider: "hsm",
        environment: "production",
        approved: true,
        approvalReference: "CAB-2026-HSM-LOCAL-REFERENCE",
        approvalIssuedAt,
        approvalReviewAt,
        now: approvalNow,
        runtimeAvailable: true,
      }),
    },
    {
      id: "hsm production provider rejects unscoped key handle",
      expected_ok: false,
      result: evaluateCustodyReference({
        provider: "hsm",
        environment: "production",
        approved: true,
        approvalReference: "CAB-2026-HSM-LOCAL-REFERENCE",
        approvalIssuedAt,
        approvalReviewAt,
        now: approvalNow,
        runtimeAvailable: true,
        providerIdentity: "hsm-cluster-a",
        expectedProviderIdentity: "hsm-cluster-a",
        keyHandle: "hsm://partition-a/wrong/current",
        allowedKeyHandles: ["hsm://partition-a/audit-checkpoint/current"],
        keyClass: "audit-checkpoint",
        expectedKeyClass: "audit-checkpoint",
        keyVersion: "audit-checkpoint-v3",
        currentKeyVersion: "audit-checkpoint-v3",
      }),
    },
    {
      id: "hsm production provider rejects missing custody audit event",
      expected_ok: false,
      result: evaluateCustodyReference({
        provider: "hsm",
        environment: "production",
        approved: true,
        approvalReference: "CAB-2026-HSM-LOCAL-REFERENCE",
        approvalIssuedAt,
        approvalReviewAt,
        now: approvalNow,
        runtimeAvailable: true,
        providerIdentity: "hsm-cluster-a",
        expectedProviderIdentity: "hsm-cluster-a",
        keyHandle: "hsm://partition-a/audit-checkpoint/current",
        allowedKeyHandles: ["hsm://partition-a/audit-checkpoint/current"],
        keyClass: "audit-checkpoint",
        expectedKeyClass: "audit-checkpoint",
        keyVersion: "audit-checkpoint-v3",
        currentKeyVersion: "audit-checkpoint-v3",
      }),
    },
    {
      id: "external-secret-store production provider fails closed without approval",
      expected_ok: false,
      result: evaluateCustodyReference({ provider: "external-secret-store", environment: "production" }),
    },
    {
      id: "external-secret-store rejects stale key version",
      expected_ok: false,
      result: evaluateCustodyReference({
        provider: "external-secret-store",
        environment: "production",
        approved: true,
        approvalReference: "CAB-2026-EXT-LOCAL-REFERENCE",
        approvalIssuedAt,
        approvalReviewAt,
        now: approvalNow,
        runtimeAvailable: true,
        providerIdentity: "external-secrets-prod-a",
        expectedProviderIdentity: "external-secrets-prod-a",
        keyHandle: "external-secret-store://prod/backup-key/current",
        allowedKeyHandles: ["external-secret-store://prod/backup-key/current"],
        keyClass: "backup-encryption",
        expectedKeyClass: "backup-encryption",
        keyVersion: "backup-key-v1",
        currentKeyVersion: "backup-key-v2",
      }),
    },
    {
      id: "softhsm fixture is local test evidence only",
      expected_ok: true,
      result: evaluateCustodyReference({
        provider: "softhsm-fixture",
        environment: "lab",
        fixture: true,
      }),
    },
    {
      id: "softhsm fixture is rejected for production custody",
      expected_ok: false,
      result: evaluateCustodyReference({
        provider: "softhsm-fixture",
        environment: "production",
        fixture: true,
      }),
    },
  ];

  const findings = await loadSecurityFindings();
  const summary = summarizeCustodyQualification({ provider_results: providerResults, findings });
  const approval = JSON.parse(await readFile(approvalPath, "utf8"));
  const approvalIssues = validatePendingProductionCustodyApproval(approval);
  const approvalResult = {
    path: approvalPath,
    ok: approvalIssues.length === 0,
    status: approval.status,
    production_custody_approved: approval.production_custody_approved,
    production_ready_claimed: approval.production_ready_claimed,
    issues: approvalIssues,
  };
  const ok = summary.ok && approvalResult.ok;
  const output = {
    schema_version: 1,
    classification: ok ? "LOCAL_CUSTODY_QUALIFICATION_PASSED_WITH_EXTERNAL_GATES" : "LOCAL_CUSTODY_QUALIFICATION_FAILED",
    qa_status: "QA_PENDING",
    production_ready_claimed: false,
    production_custody_approved: false,
    contains_production_hardware_custody_evidence: false,
    local_software_gate_passed: summary.local_software_gate_passed,
    m2_exit_gate_passed: summary.m2_exit_gate_passed,
    m2_exit_status: summary.m2_exit_status,
    inventory_count: getKeyCustodyInventory().length,
    provider_count: getCustodyProviderCatalog().length,
    provider_results: providerResults,
    approval_result: approvalResult,
    open_high_severity_count: summary.open_high_severity_count,
    open_high_severity_findings: summary.open_high_severity_findings,
    external_gates: [
      "production_key_custody_approval",
      "production_provider_runtime",
      "security_owner_approval",
      "operations_owner_approval",
      "open_p0_p1_security_findings",
    ],
    safety: {
      raw_secret_returned: false,
      private_key_returned: false,
      fallback_used_from_production_provider: false,
      softhsm_called_production_hsm: false,
      production_readiness_claimed: false,
    },
  };

  console.log(JSON.stringify(redactObject(output), null, 2));
  process.exitCode = ok ? 0 : 1;
} finally {
  await rm(tempDir, { recursive: true, force: true });
}

async function loadSecurityFindings() {
  const dir = "evidence/security/findings";
  const files = (await readdir(dir)).filter((file) => file.endsWith(".json")).sort();
  return Promise.all(files.map(async (file) => JSON.parse(await readFile(join(dir, file), "utf8"))));
}

function validatePendingProductionCustodyApproval(approval) {
  const issues = [];
  if (approval.status !== "PENDING_HUMAN_APPROVAL") {
    issues.push("status must remain PENDING_HUMAN_APPROVAL");
  }
  if (approval.production_custody_approved === true) {
    issues.push("production_custody_approved must remain false");
  }
  if (approval.production_ready_claimed === true) {
    issues.push("production readiness must not be claimed");
  }
  if (
    hasUsablePendingText(approval.provider) ||
    hasUsablePendingText(approval.hardware_or_software_model) ||
    hasUsablePendingText(approval.firmware_or_version) ||
    hasUsablePendingText(approval.environment)
  ) {
    issues.push("production provider details must remain pending");
  }
  if (Array.isArray(approval.keys_covered) && approval.keys_covered.length > 0) {
    issues.push("keys_covered must remain empty until production approval");
  }
  if (hasUsablePendingText(approval.security_approver) || hasUsablePendingText(approval.operations_approver)) {
    issues.push("security and operations approvers must remain pending");
  }
  if (hasUsablePendingText(approval.approval_date) || hasUsablePendingText(approval.expiry_or_review_date)) {
    issues.push("approval dates must remain pending");
  }
  if (hasUsablePendingText(approval.signature_or_approval_reference)) {
    issues.push("signature_or_approval_reference must remain pending");
  }
  for (const sensitiveKey of [
    "contains_private_key",
    "contains_hsm_pin",
    "contains_token",
    "contains_authorization_header",
    "contains_raw_dns01_value",
  ]) {
    if (approval[sensitiveKey] === true) {
      issues.push(`${sensitiveKey} must be false`);
    }
  }
  return issues;
}

function hasUsablePendingText(value) {
  const text = String(value ?? "").trim();
  return text.length > 0
    && !/^PENDING(?:_|$)/i.test(text)
    && !/^(?:TBD|TODO|PLACEHOLDER)$/i.test(text);
}
