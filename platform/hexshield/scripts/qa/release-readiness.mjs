#!/usr/bin/env node
import { readFile } from "node:fs/promises";

import { resolveRepoInputPaths } from "./repo-paths.mjs";

const documentChecks = [
  {
    path: "docs/performance/HEXSHIELD_V1_CAPACITY_AND_LIMITS.md",
    sections: [
      "Scope",
      "Current Baseline Evidence",
      "Required M4 Measurements",
      "Current Commands",
      "Approval Rules",
      "Current Limitations",
    ],
    terms: [
      "Product/SRE",
      "PENDING_RELEASE_CANDIDATE_RUN",
      "benchmark:api",
      "benchmark:soak",
      "qa:m4:production-topology",
      "qa:m4:release-decision",
      "backup and restore",
    ],
  },
  {
    path: "docs/release/HEXSHIELD_V1_RELEASE_READINESS.md",
    sections: [
      "Scope",
      "Current Decision",
      "Required Automated Gates",
      "Required Release Artifacts",
      "Approval Artifacts",
      "Security Rules",
      "Current Outcome",
    ],
    terms: [
      "PENDING_RELEASE_CANDIDATE",
      "qa:m4:release-readiness",
      "qa:m4:production-topology",
      "qa:m4:release-decision",
      "production signing",
      "live HexDNS",
      "not a release candidate",
    ],
  },
  {
    path: "docs/release/HEXSHIELD_V1_GO_NO_GO.md",
    sections: ["Current Decision State", "No-Go Items", "Go Criteria", "Current Outcome"],
    terms: [
      "NO_GO_PENDING_RELEASE_CANDIDATE_AND_APPROVALS",
      "M4-NG-001",
      "PENDING_HUMAN_APPROVAL",
      "BLOCKED_EXTERNAL",
    ],
  },
];

const jsonChecks = [
  {
    path: "evidence/performance/release-candidate-summary.json",
    required: {
      status: "PENDING_RELEASE_CANDIDATE_RUN",
      release_candidate_claimed: false,
      production_ready_claimed: false,
      product_sre_approved: false,
      production_gate_eligible: false,
    },
  },
  {
    path: "evidence/release/release-candidate.json",
    required: {
      status: "NOT_RELEASE_CANDIDATE",
      release_candidate_created: false,
      release_candidate_claimed: false,
      production_approved: false,
      production_ready_claimed: false,
      production_gate_eligible: false,
    },
  },
];

const defaultApprovalFiles = [
  "evidence/approvals/performance-target-approval.json",
  "evidence/approvals/security-signoff.json",
  "evidence/approvals/qa-signoff.json",
  "evidence/approvals/uat-signoff.json",
  "evidence/approvals/operations-signoff.json",
  "evidence/approvals/custody-signoff.json",
  "evidence/approvals/release-signoff.json",
];
const approvalFiles = resolveRepoInputPaths(
  approvalFilesFromEnv(process.env.HEXSHIELD_M4_RELEASE_READINESS_APPROVAL_PATHS) ?? defaultApprovalFiles,
  "Release readiness approval input",
);

const forbiddenClaims = [
  /RELEASE_CANDIDATE\s+(?:is\s+)?(?:created|complete|approved)/i,
  /PRODUCTION_APPROVED/i,
  /production\s+ready\s*:\s*(?:yes|true)/i,
  /QA_FULL\s+(?:is\s+)?(?:claimed|complete|passed)/i,
  /live\s+HexDNS\s+(?:passed|complete|verified)/i,
  /production\s+(?:release signing|custody|HSM)\s+(?:approved|complete|verified)/i,
  /human\s+(?:QA|UAT)\s+(?:signoff\s+)?(?:complete|approved|passed)/i,
];

const documentResults = [];
for (const check of documentChecks) {
  const text = await readFile(check.path, "utf8");
  const missingSections = check.sections.filter((section) => !text.includes(`## ${section}`));
  const missingTerms = check.terms.filter((term) => !text.toLowerCase().includes(term.toLowerCase()));
  const forbidden = forbiddenClaims.filter((pattern) => pattern.test(text)).map(String);
  documentResults.push({
    path: check.path,
    ok: missingSections.length === 0 && missingTerms.length === 0 && forbidden.length === 0,
    missing_sections: missingSections,
    missing_terms: missingTerms,
    forbidden_claims: forbidden,
  });
}

const jsonResults = [];
for (const check of jsonChecks) {
  const parsed = JSON.parse(await readFile(check.path, "utf8"));
  const issues = [];
  for (const [key, expected] of Object.entries(check.required)) {
    if (parsed[key] !== expected) {
      issues.push(`${key} expected ${JSON.stringify(expected)} but found ${JSON.stringify(parsed[key])}`);
    }
  }
  jsonResults.push({
    path: check.path,
    ok: issues.length === 0,
    issues,
  });
}

const approvalResults = [];
for (const path of approvalFiles) {
  const parsed = JSON.parse(await readFile(path, "utf8"));
  const issues = [];
  if (parsed.status !== "PENDING_HUMAN_APPROVAL") {
    issues.push("status must remain PENDING_HUMAN_APPROVAL");
  }
  if (parsed.approved === true || parsed.uat_approved === true) {
    issues.push("approval decision must not be true");
  }
  if (String(parsed.approval_decision ?? "").trim().toUpperCase() === "APPROVED") {
    issues.push("approval_decision must remain pending");
  }
  if (hasUsableApprovalIdentity(parsed)) {
    issues.push("approver identity must remain pending");
  }
  if (hasUsableApprovalDate(parsed.approval_date) || hasUsableApprovalDate(parsed.expiry_or_review_date)) {
    issues.push("approval dates must remain pending");
  }
  if (hasUsableApprovalReference(parsed)) {
    issues.push("signature_or_approval_reference must remain pending");
  }
  if (parsed.production_ready_claimed === true || parsed.qa_full_claimed === true) {
    issues.push("production readiness or QA_FULL must not be claimed");
  }
  for (const sensitiveKey of [
    "contains_private_key",
    "contains_hsm_pin",
    "contains_token",
    "contains_authorization_header",
    "contains_session_cookie",
    "contains_raw_dns01_value",
  ]) {
    if (parsed[sensitiveKey] === true) {
      issues.push(`${sensitiveKey} must be false`);
    }
  }
  approvalResults.push({
    path,
    ok: issues.length === 0,
    status: parsed.status,
    issues,
  });
}

const ok = documentResults.every((result) => result.ok) &&
  jsonResults.every((result) => result.ok) &&
  approvalResults.every((result) => result.ok);

console.log(JSON.stringify({
  ok,
  classification: ok ? "M4_RELEASE_READINESS_PACKAGE_READY_WITH_APPROVALS_PENDING" : "FAILED",
  qa_status: "QA_PENDING",
  release_candidate_created: false,
  release_candidate_claimed: false,
  production_ready_claimed: false,
  qa_full_claimed: false,
  contains_live_hexdns_evidence: false,
  contains_human_qa_signoff: false,
  contains_human_uat_signoff: false,
  contains_production_hardware_custody_evidence: false,
  document_results: documentResults,
  json_results: jsonResults,
  approval_results: approvalResults,
  external_gates: [
    "live_hexdns",
    "production_custody",
    "production_release_signing",
    "production_topology",
    "production_performance_approval",
  ],
  human_gates: [
    "security_signoff",
    "qa_signoff",
    "uat_signoff",
    "operations_signoff",
    "custody_signoff",
    "release_signoff",
    "performance_target_approval",
  ],
}, null, 2));
process.exitCode = ok ? 0 : 1;

function hasUsableApprovalIdentity(value) {
  return hasUsablePendingText(value.approver_name) ||
    hasUsablePendingText(value.security_approver) ||
    hasUsablePendingText(value.operations_approver) ||
    hasUsablePendingText(value.release_approver);
}

function hasUsableApprovalDate(value) {
  return hasUsablePendingText(value);
}

function hasUsableApprovalReference(value) {
  return hasUsablePendingText(value?.signature_or_approval_reference ?? value?.approval_reference ?? value);
}

function hasUsablePendingText(value) {
  const text = String(value ?? "").trim();
  return text.length > 0
    && !/^PENDING(?:_|$)/i.test(text)
    && !/^(?:TBD|TODO|PLACEHOLDER)$/i.test(text);
}

function approvalFilesFromEnv(value) {
  if (!value) {
    return null;
  }
  return value.split(",").map((item) => item.trim()).filter(Boolean);
}
