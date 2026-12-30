#!/usr/bin/env node
import { readFile } from "node:fs/promises";

import { resolveRepoInputPath } from "./repo-paths.mjs";

const requiredDocuments = [
  {
    path: "docs/runbooks/PRODUCTION_QA_READINESS.md",
    sections: [
      "Scope",
      "Production Key Custody",
      "Production Identity And Policy",
      "Production Operations",
      "HexDNS Candidate Status",
      "Execution Sequence",
      "Evidence Package",
      "External Gates",
      "Acceptance Criteria",
    ],
    terms: [
      "development-protected-filesystem",
      "docker-secret",
      "pkcs11",
      "tpm",
      "hsm",
      "external-secret-store",
      "fail closed",
      "production Keycloak",
      "production OPA",
      "PITR",
      "paging",
      "release signing",
      "provenance",
      "HexDNS",
      "BLOCKED_EXTERNAL",
      "QA_PENDING",
    ],
  },
  {
    path: "docs/runbooks/IDENTITY_AND_POLICY.md",
    sections: ["CP4A BFF Sessions", "CP4I Local OPA Runtime"],
    terms: ["Keycloak", "OPA", "client-secret rotation", "fixture", "not production readiness"],
  },
  {
    path: "docs/runbooks/KEY_CUSTODY_QUALIFICATION.md",
    sections: ["Local Software Gate", "Production Qualification", "Fixture Boundary", "Current Blockers"],
    terms: ["development-protected-filesystem", "docker-secret", "pkcs11", "tpm", "hsm", "external-secret-store", "SoftHSM", "TEST_FIXTURE_ONLY"],
  },
  {
    path: "docs/security/PRODUCTION_KEY_CUSTODY_APPROVAL.md",
    sections: ["Scope", "Required Approval Fields", "Current Local Result", "Non-Claims"],
    terms: ["PENDING_HUMAN_APPROVAL", "offline root CA", "release-signing", "backup-encryption", "security approver", "operations approver"],
  },
  {
    path: "docs/runbooks/SECURITY_PERFORMANCE_MATURITY.md",
    sections: ["Local Gates", "Evidence Rules", "Failure Response"],
    terms: ["production approval", "production hardware custody", "production release signing"],
  },
  {
    path: "docs/ga/HUMAN_QA_EXECUTION_RUNBOOK.md",
    sections: ["Scope", "Execution Order", "External Gates"],
    terms: ["production key custody", "Production Keycloak", "Production OPA", "production HA"],
  },
];

const evidenceFiles = [
  resolveRepoInputPath(
    process.env.HEXSHIELD_PRODUCTION_PREFLIGHT_PROD_QA_PATH ?? "evidence/features/PROD-QA-001.json",
    "Production preflight feature evidence input",
  ),
  "evidence/features/HXV1-M1-001.json",
  "evidence/features/HXV1-M2-001.json",
  resolveRepoInputPath(
    process.env.HEXSHIELD_PRODUCTION_PREFLIGHT_KEY_CUSTODY_PATH ?? "evidence/approvals/key-custody-approval.json",
    "Production preflight key custody input",
  ),
  "evidence/contracts/hexdns/75d9b5998f0b2488f285f485edb8d070abe45401/contract-summary.json",
  "evidence/contracts/hexdns/75d9b5998f0b2488f285f485edb8d070abe45401/contract-diff.json",
];

const forbiddenClaims = [
  /production\s+ready\s*:\s*(?:yes|true)/i,
  /production\s+readiness\s+(?:claimed|complete|approved)/i,
  /QA_FULL\s+(?:is\s+)?(?:claimed|complete|passed)/i,
  /live\s+HexDNS\s+(?:passed|complete|verified)/i,
  /production\s+(?:HSM|TPM|PKCS#11|key custody)\s+(?:approved|verified|complete)/i,
  /production\s+(?:Keycloak|OPA)\s+(?:approved|verified|complete)/i,
];

const requiredExternalGates = [
  "production_key_custody_approval",
  "production_key_provider_runtime",
  "production_keycloak_realm_approval",
  "production_keycloak_tls_ha_governance",
  "production_opa_rollout_approval",
  "production_dr_pitr_approval",
  "production_paging_approval",
  "production_ha_failover_approval",
  "production_release_signing_authority",
  "production_provenance_approval",
  "live_hexdns_endpoint_credentials",
  "live_hexdns_safe_domains",
  "human_qa_signoff",
  "human_uat_signoff",
];

const documentResults = [];
for (const document of requiredDocuments) {
  const text = await readFile(document.path, "utf8");
  const missingSections = document.sections.filter((section) => !text.includes(`## ${section}`));
  const missingTerms = document.terms.filter((term) => !text.toLowerCase().includes(term.toLowerCase()));
  const forbidden = forbiddenClaims.filter((pattern) => pattern.test(text)).map(String);
  documentResults.push({
    path: document.path,
    ok: missingSections.length === 0 && missingTerms.length === 0 && forbidden.length === 0,
    missing_sections: missingSections,
    missing_terms: missingTerms,
    forbidden_claims: forbidden,
  });
}

const evidenceResults = [];
for (const path of evidenceFiles) {
  const parsed = JSON.parse(await readFile(path, "utf8"));
  const issues = validatePreflightEvidence(path, parsed);
  evidenceResults.push({ path, ok: issues.length === 0, issues });
}

const gateResults = requiredExternalGates.map((gate) => ({
  gate,
  status: gate.startsWith("human_") ? "QA_PENDING" : "BLOCKED_EXTERNAL",
}));

const ok = documentResults.every((result) => result.ok) && evidenceResults.every((result) => result.ok);
process.stdout.write(`${JSON.stringify({
  schema_version: 1,
  classification: ok ? "PASSED" : "FAILED",
  qa_status: "QA_PENDING",
  production_ready_claimed: false,
  contains_live_hexdns_evidence: false,
  contains_human_qa_signoff: false,
  contains_production_hardware_custody_evidence: false,
  production_gate_eligible: false,
  codex_owned_preparation_complete: ok,
  document_results: documentResults,
  evidence_results: evidenceResults,
  external_gates: gateResults,
}, null, 2)}\n`);
process.exitCode = ok ? 0 : 1;

function validatePreflightEvidence(path, parsed) {
  const issues = [];
  if (parsed.production_gate_eligible === true) {
    issues.push("production_gate_eligible must remain false");
  }
  if (parsed.production_ready_claimed === true || parsed.production_ready === true || parsed.production_approved === true) {
    issues.push("production readiness or approval must not be claimed");
  }
  if (parsed.qa_full_claimed === true) {
    issues.push("QA_FULL must not be claimed");
  }
  if (parsed.contains_human_qa_signoff === true || parsed.contains_human_uat_signoff === true) {
    issues.push("human QA/UAT signoff must not be invented");
  }
  if (parsed.contains_live_hexdns_evidence === true && !isBoundedLocalHexDnsLabEvidence(path, parsed)) {
    issues.push("production live HexDNS evidence must not be claimed by preflight");
  }
  if (parsed.contains_production_hardware_custody_evidence === true) {
    issues.push("production hardware custody evidence must not be claimed by preflight");
  }
  for (const [key, value] of Object.entries(parsed.evidence_safety ?? {})) {
    if (value === true) {
      issues.push(`evidence_safety.${key} must remain false`);
    }
  }
  if (path.endsWith("/key-custody-approval.json")) {
    issues.push(...validatePendingKeyCustodyApproval(parsed));
  }
  return issues;
}

function isBoundedLocalHexDnsLabEvidence(path, parsed) {
  return path.endsWith("evidence/features/HXV1-M1-001.json") &&
    parsed.production_gate_eligible !== true &&
    parsed.production_ready_claimed !== true &&
    parsed.contains_production_hardware_custody_evidence !== true &&
    parsed.contains_human_qa_signoff !== true &&
    parsed.contains_human_uat_signoff !== true &&
    parsed.non_claims?.production_live_hexdns_evidence === false &&
    parsed.non_claims?.full_activation_evidence === false;
}

function validatePendingKeyCustodyApproval(parsed) {
  const issues = [];
  if (parsed.status !== "PENDING_HUMAN_APPROVAL") {
    issues.push("key custody approval status must remain PENDING_HUMAN_APPROVAL");
  }
  if (parsed.production_custody_approved === true) {
    issues.push("production_custody_approved must remain false");
  }
  if (
    hasUsablePendingText(parsed.provider) ||
    hasUsablePendingText(parsed.hardware_or_software_model) ||
    hasUsablePendingText(parsed.firmware_or_version) ||
    hasUsablePendingText(parsed.environment)
  ) {
    issues.push("production custody provider details must remain pending");
  }
  if (Array.isArray(parsed.keys_covered) && parsed.keys_covered.length > 0) {
    issues.push("production keys_covered must remain empty until approval");
  }
  if (hasUsablePendingText(parsed.security_approver) || hasUsablePendingText(parsed.operations_approver)) {
    issues.push("production custody approvers must remain pending");
  }
  if (hasUsablePendingText(parsed.approval_date) || hasUsablePendingText(parsed.expiry_or_review_date)) {
    issues.push("production custody approval dates must remain pending");
  }
  if (hasUsablePendingText(parsed.signature_or_approval_reference)) {
    issues.push("production custody signature_or_approval_reference must remain pending");
  }
  for (const sensitiveKey of [
    "contains_private_key",
    "contains_hsm_pin",
    "contains_token",
    "contains_authorization_header",
    "contains_raw_dns01_value",
  ]) {
    if (parsed[sensitiveKey] === true) {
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
