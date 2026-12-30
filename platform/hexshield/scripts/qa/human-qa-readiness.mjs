#!/usr/bin/env node
import { readFile } from "node:fs/promises";

import { resolveRepoInputPath } from "./repo-paths.mjs";

const signoffPath = resolveRepoInputPath(
  process.env.HEXSHIELD_HUMAN_QA_SIGNOFF_PATH ?? "evidence/approvals/qa-signoff.json",
  "Human QA signoff input",
);

const checks = [
  {
    path: "docs/ga/HUMAN_QA_EXECUTION_RUNBOOK.md",
    sections: [
      "Scope",
      "Prerequisites",
      "Execution Order",
      "Evidence Package",
      "Signoff Rules",
      "External Gates",
      "Cleanup",
    ],
    terms: [
      "QA_FULL",
      "live HexDNS",
      "production key custody",
      "UAT",
      "api:qa:sequence",
      "cp3:qa-public-interface-smoke",
      "secret-scan",
    ],
  },
  {
    path: "docs/ga/CLIENT_UI_QA_REFLECTION.md",
    sections: [
      "Current Dashboard Shape",
      "Browser-Testable Surface",
      "API-Only Workflows",
      "Frontend Questions",
      "Redaction Requirements",
      "HexDNS UI Impact",
      "QA Matrix",
      "Acceptance Notes",
    ],
    terms: [
      "server-rendered",
      "server-posted",
      "browser forms",
      "public REST API",
      "manual DNS",
      "TEST_FIXTURE_ONLY",
      "BLOCKED_EXTERNAL",
      "raw DNS-01 TXT values",
    ],
  },
  {
    path: "docs/development/NODE_SDK_DEFERRED_SCOPE.md",
    sections: ["Deferred Rows", "Current QA Impact", "Future Acceptance Criteria"],
    terms: [
      "SDK-NODE-001",
      "SDK-NODE-002",
      "SDK-NODE-003",
      "SDK-NODE-004",
      "EXCLUDED_FROM_WHOLE_APPLICATION_QA_SCOPE_UNTIL_SLICE_SPLIT",
    ],
  },
];

const forbiddenClaims = [
  /QA_FULL\s+(?:is\s+)?(?:claimed|complete|passed)/i,
  /production\s+ready\s*:\s*(?:yes|true)/i,
  /live\s+HexDNS\s+(?:passed|complete|verified)/i,
  /manual\s+DNS\s+is\s+automated/i,
];

const results = [];
for (const check of checks) {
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

const signoff = JSON.parse(await readFile(signoffPath, "utf8"));
const signoffIssues = validatePendingQaSignoff(signoff);
const signoffResult = {
  path: signoffPath,
  ok: signoffIssues.length === 0,
  status: signoff.status,
  approved: signoff.approved,
  qa_full_claimed: signoff.qa_full_claimed,
  production_ready_claimed: signoff.production_ready_claimed,
  contains_human_qa_signoff: signoff.contains_human_qa_signoff,
  issues: signoffIssues,
};

const ok = results.every((result) => result.ok) && signoffResult.ok;
console.log(
  JSON.stringify(
    {
      ok,
      checked_documents: results.length,
      qa_full_claimed: false,
      live_hexdns_claimed: false,
      production_ready_claimed: false,
      human_qa_signoff_claimed: false,
      results,
      signoff: signoffResult,
    },
    null,
    2,
  ),
);
process.exitCode = ok ? 0 : 1;

function validatePendingQaSignoff(signoff) {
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
  if (signoff.qa_full_claimed === true) {
    issues.push("QA_FULL must not be claimed");
  }
  if (signoff.production_ready_claimed === true) {
    issues.push("production readiness must not be claimed");
  }
  if (signoff.contains_human_qa_signoff === true || signoff.contains_human_uat_signoff === true) {
    issues.push("human QA/UAT signoff must not be claimed");
  }
  if (hasUsablePendingText(signoff.release_commit) || hasUsablePendingText(signoff.evidence_bundle_hash)) {
    issues.push("release and evidence binding must remain pending");
  }
  if (Array.isArray(signoff.image_digests) && signoff.image_digests.length > 0) {
    issues.push("image_digests must remain empty until human QA executes");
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
