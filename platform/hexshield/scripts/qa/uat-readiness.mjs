#!/usr/bin/env node
import { readFile } from "node:fs/promises";

import { resolveRepoInputPath } from "./repo-paths.mjs";

const signoffPath = resolveRepoInputPath(
  process.env.HEXSHIELD_UAT_SIGNOFF_PATH ?? "evidence/approvals/uat-signoff.json",
  "UAT signoff input",
);

const documentChecks = [
  {
    path: "docs/uat/HEXSHIELD_V1_UAT_PLAN.md",
    sections: [
      "Scope",
      "Roles",
      "Prerequisites",
      "Evidence Package",
      "Entry Criteria",
      "Exit Criteria",
      "External Gates",
      "Cleanup",
    ],
    terms: [
      "Docker-first application-access security control plane",
      "PENDING_HUMAN_APPROVAL",
      "live HexDNS",
      "production key custody",
      "independent QA",
      "UAT signoff",
      "npm run qa:uat:readiness",
      "raw DNS-01 TXT values",
    ],
  },
  {
    path: "docs/uat/HEXSHIELD_V1_UAT_SCRIPT.md",
    sections: [
      "Test Data",
      "Execution Order",
      "Application Onboarding",
      "Certificate Operations",
      "Access Management",
      "Operations",
      "Accessibility",
      "CLI Diagnostics",
      "Defect Handling",
      "Signoff",
    ],
    terms: [
      "DNS action required",
      "Certificate being issued",
      "Gateway configuration accepted",
      "Access policy loaded",
      "External verification passed",
      "no default application route",
      "OPA authorization fails closed",
      "evidence/approvals/uat-signoff.json",
    ],
  },
  {
    path: "docs/uat/HEXSHIELD_V1_ACCEPTANCE_MATRIX.md",
    sections: ["Decision Rules", "Required Signoff Fields"],
    terms: [
      "Application onboarding",
      "DNS-01",
      "Application record",
      "Certificate issuance",
      "Certificate rotation",
      "Envoy routing",
      "Backend mTLS",
      "Authentication",
      "Authorization",
      "Dashboard",
      "Backup and restore",
      "Air-gap release",
    ],
  },
];

const forbiddenClaims = [
  /QA_FULL\s+(?:is\s+)?(?:claimed|complete|passed)/i,
  /UAT\s+(?:is\s+)?(?:approved|complete|passed)/i,
  /production\s+ready\s*:\s*(?:yes|true)/i,
  /PRODUCTION_APPROVED/i,
  /live\s+HexDNS\s+(?:passed|complete|verified)/i,
  /manual\s+DNS\s+is\s+automated/i,
  /human\s+signoff\s+(?:complete|passed|approved)/i,
];

const results = [];
for (const check of documentChecks) {
  const text = await readFile(check.path, "utf8");
  const missingSections = check.sections.filter((section) => !text.includes(`## ${section}`));
  const missingTerms = check.terms.filter((term) => !text.toLowerCase().includes(term.toLowerCase()));
  const forbidden = forbiddenClaims.filter((pattern) => pattern.test(text)).map((pattern) => String(pattern));
  results.push({
    path: check.path,
    ok: missingSections.length === 0 && missingTerms.length === 0 && forbidden.length === 0,
    missing_sections: missingSections,
    missing_terms: missingTerms,
    forbidden_claims: forbidden,
  });
}

const signoffText = await readFile(signoffPath, "utf8");
const signoff = JSON.parse(signoffText);
const signoffIssues = validatePendingUatSignoff(signoff);
const signoffChecks = {
  path: signoffPath,
  ok: signoffIssues.length === 0,
  status: signoff.status,
  uat_approved: signoff.uat_approved,
  production_ready_claimed: signoff.production_ready_claimed,
  contains_human_uat_signoff: signoff.contains_human_uat_signoff,
  issues: signoffIssues,
};

const ok = results.every((result) => result.ok) && signoffChecks.ok;
console.log(JSON.stringify({
  ok,
  classification: ok ? "UAT_READINESS_PACKAGE_READY_WITH_HUMAN_SIGNOFF_PENDING" : "FAILED",
  checked_documents: results.length,
  qa_full_claimed: false,
  human_uat_signoff_claimed: false,
  production_ready_claimed: false,
  live_hexdns_claimed: false,
  results,
  signoff: signoffChecks,
}, null, 2));
process.exitCode = ok ? 0 : 1;

function validatePendingUatSignoff(signoff) {
  const issues = [];
  if (signoff.status !== "PENDING_HUMAN_APPROVAL") {
    issues.push("status must remain PENDING_HUMAN_APPROVAL");
  }
  if (signoff.uat_approved === true) {
    issues.push("uat_approved must remain false");
  }
  if (signoff.production_ready_claimed === true) {
    issues.push("production readiness must not be claimed");
  }
  if (signoff.contains_human_uat_signoff === true || signoff.contains_human_qa_signoff === true) {
    issues.push("human QA/UAT signoff must not be claimed");
  }
  if (
    hasUsablePendingText(signoff.release_commit) ||
    hasUsablePendingText(signoff.tested_environment) ||
    hasUsablePendingText(signoff.evidence_bundle_reference)
  ) {
    issues.push("release, environment, and evidence binding must remain pending");
  }
  if (Array.isArray(signoff.tested_image_digests) && signoff.tested_image_digests.length > 0) {
    issues.push("tested_image_digests must remain empty until human UAT executes");
  }
  if (hasUsableNestedText(signoff.reviewers)) {
    issues.push("reviewer identity must remain pending");
  }
  if (hasUsableNestedText(signoff.decisions)) {
    issues.push("reviewer decisions must remain pending");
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

function hasUsableNestedText(value) {
  if (!value || typeof value !== "object") {
    return false;
  }
  return Object.values(value).some((entry) => hasUsablePendingText(entry));
}

function hasUsablePendingText(value) {
  const text = String(value ?? "").trim();
  return text.length > 0
    && !/^PENDING(?:_|$)/i.test(text)
    && !/^(?:TBD|TODO|PLACEHOLDER)$/i.test(text);
}
