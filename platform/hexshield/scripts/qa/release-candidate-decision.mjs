#!/usr/bin/env node
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, relative, resolve, sep } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { redactObject, redactSensitive } from "../../internal/logging/redaction.js";

const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const evidencePath = process.env.HEXSHIELD_M4_RELEASE_DECISION_EVIDENCE_PATH ?? null;
const startedAt = new Date().toISOString();
const decisionNow = decisionTimestamp(process.env.HEXSHIELD_M4_RELEASE_DECISION_NOW ?? startedAt);

const releasePath = process.env.HEXSHIELD_M4_RELEASE_EVIDENCE_PATH ?? "evidence/release/release-candidate.json";
const performancePath = process.env.HEXSHIELD_M4_PERFORMANCE_EVIDENCE_PATH ?? "evidence/performance/release-candidate-summary.json";
const defaultApprovalPaths = [
  "evidence/approvals/performance-target-approval.json",
  "evidence/approvals/security-signoff.json",
  "evidence/approvals/qa-signoff.json",
  "evidence/approvals/uat-signoff.json",
  "evidence/approvals/operations-signoff.json",
  "evidence/approvals/custody-signoff.json",
  "evidence/approvals/release-signoff.json",
];
const approvalPaths = approvalPathsFromEnv(process.env.HEXSHIELD_M4_APPROVAL_PATHS) ?? defaultApprovalPaths;

const packageJson = readJson("package.json");
const release = readJson(releasePath);
const performance = readJson(performancePath);
const approvals = approvalPaths.map((path) => ({ path, value: readJson(path) }));
const currentCommit = git(["rev-parse", "HEAD"]) ?? "UNKNOWN";

const gates = [
  gate("release_status", release.status === "NOT_RELEASE_CANDIDATE" && release.release_candidate_created === false, "Release-candidate status must remain false before this decision gate creates no artifact."),
  gate("full_duration_local_soak", release.full_duration_local_soak_retest?.status === "M4_FULL_DURATION_SOAK_PASSED", "Full-duration local soak evidence must be retained."),
  gate("local_supply_chain", release.local_release_supply_chain_evidence?.status === "M4_LOCAL_RELEASE_SUPPLY_CHAIN_EVIDENCE_PASSED_WITH_EXTERNAL_APPROVALS_PENDING", "Local supply-chain evidence must be retained."),
  gate("external_scanners", release.external_scanner_qualification?.contains_external_scanner_reports === true, "External scanner reports for the exact release candidate are missing."),
  gate("production_topology", release.production_topology_qualification?.contains_production_topology_evidence === true, "Production-topology performance evidence is missing."),
  gate("database_pool_saturation", release.production_topology_qualification?.contains_database_pool_saturation_evidence === true, "Database-pool saturation evidence is missing."),
  gate("product_sre_approval", performance.product_sre_approved === true || release.production_topology_qualification?.product_sre_approved === true, "Product/SRE performance approval is missing."),
  gate("live_hexdns", release.contains_live_hexdns_evidence === true, "Live HexDNS evidence is missing."),
  gate("production_custody", release.contains_production_hardware_custody_evidence === true, "Production hardware or approved external custody evidence is missing."),
  gate("production_signing", release.local_release_supply_chain_evidence?.production_release_signing === true, "Production signing/provenance approval is missing."),
  gate("release_artifacts", releaseArtifactsReady(), "Exact release-candidate commit, image digest set, and evidence bundle hash are missing or malformed."),
  ...approvals.map(({ path, value }) => approvalGate(path, value)),
];

const forbiddenClaimChecks = [
  gate("no_production_ready_claim", release.production_ready_claimed !== true && performance.production_ready_claimed !== true, "Production readiness must not be claimed before approval."),
  gate("no_qa_full_claim", approvals.every(({ value }) => value.qa_full_claimed !== true) && release.qa_full_claimed !== true, "QA_FULL must not be claimed without human QA signoff."),
  gate("no_sensitive_approval_payloads", approvals.every(({ value }) => noSensitiveApprovalFlags(value)), "Approval artifacts must not retain raw secrets, tokens, keys, cookies, HSM PINs, or raw DNS-01 values."),
];

const blockers = [...gates, ...forbiddenClaimChecks]
  .filter((item) => item.status !== "PASSED")
  .map((item) => ({
    id: item.id,
    status: item.status,
    reason: item.reason,
  }));
const passed = blockers.length === 0;

const result = {
  schema_version: 1,
  artifact_type: "hexshield_v1_m4_release_candidate_decision",
  ok: passed,
  classification: passed
    ? "M4_RELEASE_CANDIDATE_CREATION_ALLOWED"
    : "M4_RELEASE_CANDIDATE_DECISION_BLOCKED_GATES_OPEN",
  status: passed ? "RELEASE_CANDIDATE_READY" : "BLOCKED_EXTERNAL_OR_HUMAN",
  blocked_not_passed: !passed,
  started_at: startedAt,
  completed_at: new Date().toISOString(),
  commit: currentCommit,
  branch: git(["branch", "--show-current"]) ?? "UNKNOWN",
  tested_worktree_clean: (git(["status", "--porcelain"]) ?? "").trim() === "",
  package_name: packageJson.name,
  package_version: packageJson.version,
  qa_status: "QA_PENDING",
  release_candidate_created: false,
  release_candidate_claimed: false,
  release_candidate_creation_allowed: passed,
  production_approved: false,
  production_ready_claimed: false,
  qa_full_claimed: false,
  contains_external_scanner_reports: release.external_scanner_qualification?.contains_external_scanner_reports === true,
  contains_production_topology_evidence: release.production_topology_qualification?.contains_production_topology_evidence === true,
  contains_database_pool_saturation_evidence: release.production_topology_qualification?.contains_database_pool_saturation_evidence === true,
  contains_live_hexdns_evidence: release.contains_live_hexdns_evidence === true,
  contains_human_qa_signoff: release.contains_human_qa_signoff === true,
  contains_human_uat_signoff: release.contains_human_uat_signoff === true,
  contains_production_hardware_custody_evidence: release.contains_production_hardware_custody_evidence === true,
  production_gate_eligible: false,
  gate_results: [...gates, ...forbiddenClaimChecks],
  blockers,
  approval_results: approvals.map(({ path, value }) => ({
    path,
    status: value.status,
    approved: value.approved === true || value.uat_approved === true,
    approval_date_valid: parseApprovalTimestamp(value.approval_date) !== null,
    expiry_or_review_date_valid: parseApprovalTimestamp(value.expiry_or_review_date) !== null,
    approval_reference_present: hasApprovalReference(value),
    approver_identity_present: hasUsableText(value.approver_name) && hasUsableText(value.approver_role),
    approval_decision_present: approvalDecisionApproved(value),
    release_commit_matches: releaseCommitMatches(value),
    image_digests_match: imageDigestsMatch(value.image_digests),
    evidence_bundle_hash_present: hasUsableText(value.evidence_bundle_hash),
    evidence_bundle_hash_matches: evidenceBundleHashMatches(value),
    limitations_present: Array.isArray(value.limitations),
    production_ready_claimed: value.production_ready_claimed === true,
    qa_full_claimed: value.qa_full_claimed === true,
  })),
  refusal_rules: {
    release_candidate_is_not_created_by_this_gate: true,
    blocker_is_not_pass: true,
    local_benchmark_is_not_production_topology: true,
    pending_approval_is_not_approval: true,
    local_signature_is_not_production_signing: true,
    raw_secrets_printed: false,
    raw_dns01_values_printed: false,
    private_keys_printed: false,
  },
  next_action: passed
    ? "Create the exact release-candidate artifacts in a controlled release process and bind them to the approved evidence bundle."
    : "Close every listed external or human blocker before creating any release-candidate artifact.",
};
result.result_digest = hashJson({ ...result, result_digest: undefined });

if (evidencePath) {
  writeEvidence(evidencePath, redactObject(result));
}

console.log(JSON.stringify(redactObject(result), null, 2));
process.exitCode = passed ? 0 : 3;

function gate(id, condition, reason) {
  return {
    id,
    status: condition ? "PASSED" : "BLOCKED",
    reason: condition ? null : reason,
  };
}

function approvalGate(path, value) {
  const validation = validateApprovalArtifact(path, value);
  return gate(approvalId(path), validation.ok, validation.reason);
}

function validateApprovalArtifact(path, value) {
  if (value.status !== "APPROVED" || (value.approved !== true && value.uat_approved !== true)) {
    return {
      ok: false,
      reason: `${path} is not approved by an authorized reviewer.`,
    };
  }

  if (!hasUsableText(value.approver_name) || !hasUsableText(value.approver_role)) {
    return {
      ok: false,
      reason: `${path} approval is missing approver_name or approver_role.`,
    };
  }

  if (!approvalDecisionApproved(value)) {
    return {
      ok: false,
      reason: `${path} approval_decision must be APPROVED.`,
    };
  }

  if (!releaseCommitMatches(value)) {
    return {
      ok: false,
      reason: `${path} approval release_commit does not match the release evidence.`,
    };
  }

  if (!imageDigestsMatch(value.image_digests)) {
    return {
      ok: false,
      reason: `${path} approval image_digests do not match the release evidence.`,
    };
  }

  if (!evidenceBundleHashMatches(value)) {
    return {
      ok: false,
      reason: `${path} approval evidence_bundle_hash does not match the release evidence.`,
    };
  }

  if (!Array.isArray(value.limitations)) {
    return {
      ok: false,
      reason: `${path} approval limitations must be an array.`,
    };
  }

  const approvalDate = parseApprovalTimestamp(value.approval_date);
  if (!approvalDate) {
    return {
      ok: false,
      reason: `${path} approval is missing a valid approval_date timestamp.`,
    };
  }
  if (approvalDate > decisionNow) {
    return {
      ok: false,
      reason: `${path} approval_date must not be in the future for this release decision.`,
    };
  }

  const reviewDate = parseApprovalTimestamp(value.expiry_or_review_date);
  if (!reviewDate) {
    return {
      ok: false,
      reason: `${path} approval is missing a valid expiry_or_review_date timestamp.`,
    };
  }

  if (reviewDate <= approvalDate) {
    return {
      ok: false,
      reason: `${path} approval review/expiry timestamp must be after approval_date.`,
    };
  }

  if (reviewDate <= decisionNow) {
    return {
      ok: false,
      reason: `${path} approval review/expiry timestamp is expired for this release decision.`,
    };
  }

  if (!hasApprovalReference(value)) {
    return {
      ok: false,
      reason: `${path} approval is missing a signature_or_approval_reference.`,
    };
  }

  return { ok: true, reason: null };
}

function approvalId(path) {
  return basename(path)
    .replace(".json", "")
    .replaceAll("-", "_");
}

function approvalPathsFromEnv(value) {
  if (!value) {
    return null;
  }
  return value.split(",").map((item) => item.trim()).filter(Boolean);
}

function hasApprovalReference(value) {
  return hasUsableText(value.signature_or_approval_reference);
}

function hasUsableText(value) {
  const text = String(value ?? "").trim();
  return text.length > 0
    && !/^PENDING(?:_|$)/i.test(text)
    && !/^(?:TBD|TODO|PLACEHOLDER)$/i.test(text);
}

function approvalDecisionApproved(value) {
  return String(value.approval_decision ?? "").trim().toUpperCase() === "APPROVED";
}

function releaseArtifactsReady() {
  return isFullGitSha(release.release_commit)
    && Array.isArray(release.image_digests)
    && release.image_digests.length > 0
    && uniqueStrings(release.image_digests)
    && release.image_digests.every(isSha256Digest)
    && isSha256Digest(release.evidence_bundle_hash);
}

function releaseCommitMatches(value) {
  return isFullGitSha(release.release_commit)
    && isFullGitSha(value.release_commit)
    && value.release_commit === release.release_commit;
}

function imageDigestsMatch(value) {
  if (!Array.isArray(value) || !Array.isArray(release.image_digests)) {
    return false;
  }
  if (value.length === 0 || release.image_digests.length === 0 || value.length !== release.image_digests.length) {
    return false;
  }
  if (!uniqueStrings(value) || !uniqueStrings(release.image_digests)) {
    return false;
  }
  const actual = value.map((item) => String(item)).sort();
  const expected = release.image_digests.map((item) => String(item)).sort();
  if (!actual.every(isSha256Digest) || !expected.every(isSha256Digest)) {
    return false;
  }
  return actual.every((item, index) => item === expected[index]);
}

function evidenceBundleHashMatches(value) {
  return isSha256Digest(release.evidence_bundle_hash)
    && isSha256Digest(value.evidence_bundle_hash)
    && value.evidence_bundle_hash === release.evidence_bundle_hash;
}

function isFullGitSha(value) {
  return /^[a-f0-9]{40}$/i.test(String(value ?? "").trim());
}

function isSha256Digest(value) {
  return /^sha256:[a-f0-9]{64}$/i.test(String(value ?? "").trim());
}

function uniqueStrings(values) {
  const strings = values.map((item) => String(item));
  return new Set(strings).size === strings.length;
}

function parseApprovalTimestamp(value) {
  if (typeof value !== "string") {
    return null;
  }
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?(?:Z|[+-]\d{2}:\d{2})$/.test(value)) {
    return null;
  }
  const timestamp = new Date(value);
  return Number.isNaN(timestamp.getTime()) ? null : timestamp;
}

function decisionTimestamp(value) {
  const timestamp = parseApprovalTimestamp(value);
  if (!timestamp) {
    throw new Error("Release decision timestamp must be an ISO-8601 timestamp with an explicit timezone.");
  }
  return timestamp;
}

function noSensitiveApprovalFlags(value) {
  return [
    "contains_private_key",
    "contains_hsm_pin",
    "contains_token",
    "contains_authorization_header",
    "contains_session_cookie",
    "contains_raw_dns01_value",
  ].every((key) => value[key] !== true);
}

function readJson(path) {
  const absolute = resolveInputPath(path);
  try {
    return JSON.parse(readFileSync(absolute, "utf8"));
  } catch (error) {
    throw new Error(`${inputLabel(path)}: ${redactSensitive(error.message)}`);
  }
}

function resolveInputPath(path) {
  const absolute = resolve(repoRoot, path);
  const relativePath = relative(repoRoot, absolute);
  if (relativePath.startsWith("..") || relativePath.includes(`..${sep}`)) {
    throw new Error("Release decision input path must stay inside repository.");
  }
  return absolute;
}

function inputLabel(path) {
  const relativePath = relative(repoRoot, resolve(repoRoot, path));
  if (relativePath.startsWith("..") || relativePath.includes(`..${sep}`)) {
    return "release-decision-input";
  }
  return relativePath;
}

function writeEvidence(path, value) {
  const absolute = resolve(repoRoot, path);
  const relativePath = relative(repoRoot, absolute);
  if (relativePath.startsWith("..") || relativePath.includes(`..${sep}`)) {
    throw new Error("Evidence path must stay inside repository");
  }
  if (!relativePath.startsWith(`evidence${sep}execution${sep}`)) {
    throw new Error("Evidence path must be under evidence/execution/");
  }
  mkdirSync(dirname(absolute), { recursive: true });
  writeFileSync(absolute, `${JSON.stringify(value, null, 2)}\n`);
}

function hashJson(value) {
  return createHash("sha256").update(JSON.stringify(value)).digest("hex");
}

function git(args) {
  try {
    const result = spawnSync("git", args, {
      cwd: repoRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    return result.status === 0 ? result.stdout.trim() : null;
  } catch {
    return null;
  }
}
