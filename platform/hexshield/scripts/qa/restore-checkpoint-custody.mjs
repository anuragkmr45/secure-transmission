#!/usr/bin/env node
import { generateKeyPairSync } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";

import { redactObject } from "../../internal/logging/redaction.js";
import {
  createSignedRestoreCheckpoint,
  markRestoreSecurityDomainRecovered,
  stateDocumentDigest,
  verifyRestoreCheckpoint,
} from "../../internal/control-plane/restore-reconciliation.js";
import { resolveRepoInputPath } from "./repo-paths.mjs";

const now = new Date("2026-07-24T15:01:00.000Z");
const tempDir = await mkdtemp(join(tmpdir(), "hexshield-restore-checkpoint-custody-"));
const repoRoot = resolve(new URL("../..", import.meta.url).pathname);
const operationsSignoffPath = resolveRepoInputPath(
  process.env.HEXSHIELD_RESTORE_OPERATIONS_SIGNOFF_PATH ?? "evidence/approvals/operations-signoff.json",
  "Restore operations signoff input",
);

try {
  const operationsSignoff = await readRepoJson(operationsSignoffPath);
  const operationsSignoffIssues = validatePendingOperationsSignoff(operationsSignoff);
  const operationsSignoffResult = {
    path: operationsSignoffPath,
    ok: operationsSignoffIssues.length === 0,
    status: operationsSignoff.status,
    approved: operationsSignoff.approved,
    production_ready_claimed: operationsSignoff.production_ready_claimed,
    issues: operationsSignoffIssues,
  };
  const keyReference = join(tempDir, "lab-audit-checkpoint-key-reference");
  await writeFile(keyReference, "restore-checkpoint-lab-fixture\n", { mode: 0o600 });
  const signing = generateKeyPairSync("ed25519");
  const checkpoint = createSignedRestoreCheckpoint({
    payload: checkpointPayload(),
    keyId: "restore-checkpoint-lab-v1",
    signingKey: signing.privateKey,
  });
  const trustedKeys = { "restore-checkpoint-lab-v1": signing.publicKey };

  const scenarios = [
    {
      id: "lab protected-file audit-checkpoint metadata verifies",
      expected_ok: true,
      expected_reason: null,
      result: verifyRestoreCheckpoint({
        checkpoint,
        trustedKeys,
        trustedKeyMetadata: {
          "restore-checkpoint-lab-v1": {
            key_class: "audit-checkpoint",
            provider: "development-protected-filesystem",
            path: keyReference,
          },
        },
        now,
      }),
    },
    {
      id: "production checkpoint rejects missing custody metadata",
      expected_ok: false,
      expected_reason: "RESTORE_CHECKPOINT_CUSTODY_METADATA_REQUIRED",
      result: verifyRestoreCheckpoint({
        checkpoint,
        trustedKeys,
        environment: "production",
        now,
      }),
    },
    {
      id: "production checkpoint rejects development filesystem fallback",
      expected_ok: false,
      expected_reason: "DEVELOPMENT_FILESYSTEM_NOT_PRODUCTION_CUSTODY",
      result: verifyRestoreCheckpoint({
        checkpoint,
        trustedKeys,
        trustedKeyMetadata: {
          "restore-checkpoint-lab-v1": {
            key_class: "audit-checkpoint",
            provider: "development-protected-filesystem",
            path: keyReference,
          },
        },
        environment: "production",
        now,
      }),
    },
    {
      id: "production checkpoint rejects SoftHSM fixture",
      expected_ok: false,
      expected_reason: "SOFTHSM_FIXTURE_NOT_PRODUCTION_CUSTODY",
      result: verifyRestoreCheckpoint({
        checkpoint,
        trustedKeys,
        trustedKeyMetadata: {
          "restore-checkpoint-lab-v1": {
            key_class: "audit-checkpoint",
            provider: "softhsm-fixture",
            fixture: true,
          },
        },
        environment: "production",
        now,
      }),
    },
    {
      id: "production checkpoint rejects unapproved HSM reference",
      expected_ok: false,
      expected_reason: "PRODUCTION_PROVIDER_RUNTIME_NOT_APPROVED",
      result: verifyRestoreCheckpoint({
        checkpoint,
        trustedKeys,
        trustedKeyMetadata: {
          "restore-checkpoint-lab-v1": {
            key_class: "audit-checkpoint",
            provider: "hsm",
          },
        },
        environment: "production",
        now,
      }),
    },
    {
      id: "production checkpoint rejects wrong key class",
      expected_ok: false,
      expected_reason: "RESTORE_CHECKPOINT_KEY_CLASS_INVALID",
      result: verifyRestoreCheckpoint({
        checkpoint,
        trustedKeys,
        trustedKeyMetadata: {
          "restore-checkpoint-lab-v1": {
            key_class: "release-signing",
            provider: "hsm",
            approved: true,
            runtime_available: true,
            approval_reference: "TEST-FIXTURE-ONLY",
          },
        },
        environment: "production",
        now,
      }),
    },
  ];
  const scenarioFailures = scenarios.filter((scenario) =>
    scenario.result.ok !== scenario.expected_ok
    || (scenario.expected_reason && scenario.result.reason !== scenario.expected_reason));
  const recoveryScenarios = await securityDomainRecoveryScenarios();
  const recoveryFailures = recoveryScenarios.filter((scenario) =>
    scenario.result.ok !== scenario.expected_ok
    || (scenario.expected_reason && scenario.result.reason !== scenario.expected_reason));
  const ok = scenarioFailures.length === 0 && recoveryFailures.length === 0 && operationsSignoffResult.ok;

  const output = {
    schema_version: 1,
    classification:
      ok
        ? "RESTORE_CHECKPOINT_CUSTODY_LOCAL_GATE_PASSED_WITH_EXTERNAL_GATES"
        : "RESTORE_CHECKPOINT_CUSTODY_LOCAL_GATE_FAILED",
    qa_status: "QA_PENDING",
    production_ready_claimed: false,
    production_custody_approved: false,
    contains_production_hardware_custody_evidence: false,
    local_lab_checkpoint_verified: scenarios[0].result.ok === true,
    production_checkpoint_without_approval_failed_closed:
      scenarios.slice(1).every((scenario) => scenario.result.ok === false),
    restore_security_domain_recovery_validated: recoveryFailures.length === 0,
    scenario_results: scenarios,
    scenario_failures: scenarioFailures.map((scenario) => scenario.id),
    recovery_scenario_results: recoveryScenarios,
    recovery_scenario_failures: recoveryFailures.map((scenario) => scenario.id),
    operations_signoff: operationsSignoffResult,
    external_gates: [
      "production_audit_checkpoint_key_custody_approval",
      "production_dr_pitr_drill",
      "security_owner_approval",
      "operations_owner_approval",
      "independent_qa",
      "uat",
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

async function readRepoJson(path) {
  const resolved = resolve(repoRoot, path);
  const relativePath = relative(repoRoot, resolved);
  if (relativePath.startsWith("..") || relativePath.includes("..")) {
    throw new Error("restore checkpoint input path must stay inside repository");
  }
  return JSON.parse(await readFile(resolved, "utf8"));
}

function validatePendingOperationsSignoff(signoff) {
  const issues = [];
  if (signoff.status !== "PENDING_HUMAN_APPROVAL") {
    issues.push("status must remain PENDING_HUMAN_APPROVAL");
  }
  if (signoff.approved === true) {
    issues.push("approved must remain false");
  }
  if (String(signoff.approval_decision ?? "").trim().toUpperCase() === "APPROVED") {
    issues.push("approval_decision must remain pending");
  }
  if (signoff.production_ready_claimed === true) {
    issues.push("production readiness must not be claimed");
  }
  if (hasUsablePendingText(signoff.release_commit) || hasUsablePendingText(signoff.evidence_bundle_hash)) {
    issues.push("release and evidence binding must remain pending");
  }
  if (Array.isArray(signoff.image_digests) && signoff.image_digests.length > 0) {
    issues.push("image_digests must remain empty until operations approval");
  }
  if (hasUsablePendingText(signoff.approver_name)) {
    issues.push("approver_name must remain pending");
  }
  if (hasUsablePendingText(signoff.approval_date) || hasUsablePendingText(signoff.expiry_or_review_date)) {
    issues.push("approval dates must remain pending");
  }
  if (hasUsablePendingText(signoff.signature_or_approval_reference)) {
    issues.push("signature_or_approval_reference must remain pending");
  }
  for (const sensitiveKey of [
    "contains_private_key",
    "contains_hsm_pin",
    "contains_token",
    "contains_authorization_header",
    "contains_session_cookie",
    "contains_raw_dns01_value",
  ]) {
    if (signoff[sensitiveKey] === true) {
      issues.push(`${sensitiveKey} must be false`);
    }
  }
  return issues;
}

function hasUsablePendingText(value) {
  const text = String(value ?? "").trim();
  return text.length > 0
    && !/^PENDING(?:_|$)/i.test(text)
    && !/^PENDING_RELEASE_CANDIDATE$/i.test(text)
    && !/^(?:TBD|TODO|PLACEHOLDER)$/i.test(text);
}

async function securityDomainRecoveryScenarios() {
  const checkpointDigest = "a".repeat(64);
  const observedNow = new Date("2026-07-24T15:01:00.000Z");
  const validCertificate = {
    certificate_id: "cert-restore-valid",
    status: "ISSUED",
    not_after: "2026-08-24T15:00:00.000Z",
    revoked: false,
  };
  const revokedCertificate = {
    certificate_id: "cert-restore-revoked",
    status: "ISSUED",
    not_after: "2026-08-24T15:00:00.000Z",
    revoked: true,
  };
  const retiredTrustBundle = {
    trust_bundle_version: "trust-retired",
    status: "RETIRED",
    retired: true,
  };
  const stalePolicyBundle = {
    bundle_version: "policy-stale",
    status: "RETIRED",
    retired: true,
  };
  const cases = [
    {
      id: "valid certificate security-domain recovery passes",
      expected_ok: true,
      domain: "certificate",
      subject_id: "cert-restore-valid",
      state_document: validCertificate,
    },
    {
      id: "matching revoked certificate digest fails closed",
      expected_ok: false,
      expected_reason: "RESTORE_CERTIFICATE_REVOKED",
      domain: "certificate",
      subject_id: "cert-restore-revoked",
      state_document: revokedCertificate,
    },
    {
      id: "matching retired trust-bundle digest fails closed",
      expected_ok: false,
      expected_reason: "RESTORE_TRUST_BUNDLE_RETIRED",
      domain: "trust_bundle",
      subject_id: "trust-retired",
      state_document: retiredTrustBundle,
    },
    {
      id: "matching stale policy-bundle digest fails closed",
      expected_ok: false,
      expected_reason: "RESTORE_POLICY_BUNDLE_STALE",
      domain: "policy_bundle",
      subject_id: "policy-stale",
      state_document: stalePolicyBundle,
    },
  ];

  return Promise.all(cases.map(async (scenario) => {
    const target = createSecurityDomainTarget({
      checkpointDigest,
      domain: scenario.domain,
      subjectId: scenario.subject_id,
      expectedDigest: stateDocumentDigest(scenario.state_document),
    });
    try {
      const result = await markRestoreSecurityDomainRecovered(target, {
        checkpointDigest,
        domain: scenario.domain,
        subjectId: scenario.subject_id,
        stateDocument: scenario.state_document,
        now: observedNow,
      });
      return {
        id: scenario.id,
        expected_ok: scenario.expected_ok,
        expected_reason: scenario.expected_reason ?? null,
        result: { ok: result.ok, reason: null },
      };
    } catch (error) {
      return {
        id: scenario.id,
        expected_ok: scenario.expected_ok,
        expected_reason: scenario.expected_reason ?? null,
        result: {
          ok: false,
          reason: String(error?.code ?? "").toUpperCase(),
        },
      };
    }
  }));
}

function createSecurityDomainTarget({ checkpointDigest, domain, subjectId, expectedDigest }) {
  return {
    recovered: false,
    async query(sql, params) {
      const text = String(sql).replace(/\s+/g, " ").trim();
      if (!text.startsWith("UPDATE security_domain_restore_watermarks")) {
        throw new Error("unexpected restore security-domain query");
      }
      const [actualCheckpointDigest, actualDomain, actualSubjectId, actualDigest] = params;
      if (
        actualCheckpointDigest !== checkpointDigest ||
        actualDomain !== domain ||
        actualSubjectId !== subjectId ||
        actualDigest !== expectedDigest
      ) {
        return { rows: [], rowCount: 0 };
      }
      this.recovered = true;
      return {
        rows: [{ domain, subject_id: subjectId, checkpoint_digest: checkpointDigest }],
        rowCount: 1,
      };
    },
  };
}

function checkpointPayload() {
  return {
    schema_version: 1,
    checkpoint_id: "restore-checkpoint-custody-lab-v1",
    created_at: "2026-07-24T15:00:00.000Z",
    outbox_cutoff: "2026-07-24T15:00:00.000Z",
    control_planes: [
      {
        plane: "xds",
        node_id: "gateway-a",
        minimum_generation: 6,
        state_digest: "1".repeat(64),
      },
      {
        plane: "sds",
        node_id: "gateway-a",
        minimum_generation: 6,
        state_digest: "2".repeat(64),
      },
    ],
    applications: [
      {
        application_id: "11111111-1111-4111-8111-111111111111",
        minimum_generation: 6,
      },
    ],
    security_domains: [
      {
        domain: "certificate",
        subject_id: "cert-restore-1",
        state_digest: "3".repeat(64),
      },
      {
        domain: "policy_bundle",
        subject_id: "policy-v6",
        state_digest: "4".repeat(64),
      },
      {
        domain: "trust_bundle",
        subject_id: "trust-v6",
        state_digest: "5".repeat(64),
      },
    ],
  };
}
