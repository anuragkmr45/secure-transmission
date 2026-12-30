#!/usr/bin/env node
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, relative, resolve, sep } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { redactObject, redactSensitive } from "../../internal/logging/redaction.js";

const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const evidencePath = process.env.HEXSHIELD_M4_PRODUCTION_TOPOLOGY_EVIDENCE_PATH ?? null;
const inputPath = process.env.HEXSHIELD_M4_PRODUCTION_TOPOLOGY_INPUT ?? null;
const releaseCandidatePath = process.env.HEXSHIELD_M4_RELEASE_EVIDENCE_PATH ?? "evidence/release/release-candidate.json";
const startedAt = new Date().toISOString();
const decisionNow = decisionTimestamp(process.env.HEXSHIELD_M4_PRODUCTION_TOPOLOGY_DECISION_NOW ?? startedAt);

const packageJson = JSON.parse(readFileSync(resolve(repoRoot, "package.json"), "utf8"));
const releaseCandidateStatus = readRepoJson(releaseCandidatePath, "production-topology release input");
const currentCommit = git(["rev-parse", "HEAD"]) ?? "UNKNOWN";

const requiredExternalInputs = [
  "approved production-like topology descriptor",
  "exact 1.0.0-rc.N source commit and image digest set",
  "approved load shape and traffic mix",
  "database-pool target, saturation threshold, and observed peak/waiting metrics",
  "API, dashboard, worker, xDS/SDS, OPA, Envoy, certificate lifecycle, and protected-path measurements",
  "restart, outage, HA, backup/restore, anti-replay, and forward-recovery execution evidence",
  "Product/SRE performance target approval",
  "sanitized evidence bundle hash with no raw secrets or DNS-01 values",
];

let input = null;
let inputError = null;
if (inputPath) {
  try {
    input = readInputArtifact(inputPath);
  } catch (error) {
    inputError = redactSensitive(error.message);
  }
}

const validationIssues = input ? validateInputArtifact(input) : [];
if (inputError) {
  validationIssues.push(inputError);
}

const releaseCandidateMissing = !releaseCandidateReady();
const blockedByMissingInput = !inputPath;
const blocked = blockedByMissingInput || releaseCandidateMissing;
const passed = !blocked && validationIssues.length === 0;

const classification = passed
  ? "M4_PRODUCTION_TOPOLOGY_QUALIFICATION_PASSED"
  : blockedByMissingInput
    ? "M4_PRODUCTION_TOPOLOGY_QUALIFICATION_BLOCKED_INPUT_MISSING"
    : releaseCandidateMissing
      ? "M4_PRODUCTION_TOPOLOGY_QUALIFICATION_BLOCKED_RELEASE_CANDIDATE_MISSING"
      : "M4_PRODUCTION_TOPOLOGY_QUALIFICATION_FAILED_INVALID_EVIDENCE";

const result = {
  schema_version: 1,
  artifact_type: "hexshield_v1_m4_production_topology_qualification",
  ok: passed,
  classification,
  status: passed ? "IMPLEMENTED_AND_RUNTIME_VERIFIED" : blocked ? "BLOCKED_EXTERNAL" : "FAILED",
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
  release_candidate_creation_allowed: false,
  production_approved: false,
  production_ready_claimed: false,
  qa_full_claimed: false,
  product_sre_approved: passed,
  contains_production_topology_evidence: passed,
  contains_database_pool_saturation_evidence: passed,
  contains_external_scanner_reports: false,
  contains_live_hexdns_evidence: false,
  contains_human_qa_signoff: false,
  contains_human_uat_signoff: false,
  contains_production_hardware_custody_evidence: false,
  production_gate_eligible: false,
  release_candidate_status: {
    status: releaseCandidateStatus.status,
    release_candidate_created: releaseCandidateStatus.release_candidate_created,
    release_commit: releaseCandidateStatus.release_commit,
    image_digest_count: Array.isArray(releaseCandidateStatus.image_digests)
      ? releaseCandidateStatus.image_digests.length
      : 0,
    evidence_bundle_hash_present: isSha256Digest(releaseCandidateStatus.evidence_bundle_hash),
  },
  input_artifact: inputPath
    ? {
        path: redactSensitive(inputPath),
        sha256: input ? hashJson(input) : null,
        accepted: passed,
      }
    : null,
  validation_issues: validationIssues,
  required_external_inputs: requiredExternalInputs,
  required_measurements: [
    "api_p50_p95_p99",
    "error_rate",
    "throughput",
    "database_connections",
    "pool_saturation",
    "worker_throughput",
    "queue_age",
    "xds_sds_delivery",
    "opa_decisions",
    "envoy_protected_request_path",
    "certificate_issuance_renewal_rotation",
    "dashboard_response_and_size",
    "cpu_memory_file_descriptors",
    "bounded_soak",
    "backup_restore_duration",
  ],
  required_failure_cases: [
    "api_restart",
    "worker_restart",
    "xds_outage",
    "sds_outage",
    "database_failover_or_restart",
    "backup_restore",
    "anti_replay",
    "forward_recovery",
  ],
  refusal_rules: {
    missing_topology_is_not_pass: true,
    local_benchmark_is_not_production_topology: true,
    product_sre_approval_is_not_invented: true,
    release_candidate_missing_is_not_production_load_evidence: true,
    raw_secrets_printed: false,
    raw_dns01_values_printed: false,
    private_keys_printed: false,
  },
  next_action: passed
    ? "Retain this sanitized production-topology evidence with the exact release-candidate evidence bundle and continue remaining M4 gates."
    : "Provide an approved sanitized production-topology evidence JSON for the exact release candidate, including database-pool saturation, failure/recovery measurements, and Product/SRE approval.",
};
result.result_digest = hashJson({ ...result, result_digest: undefined });

if (evidencePath) {
  writeEvidence(evidencePath, redactObject(result));
}

console.log(JSON.stringify(redactObject(result), null, 2));
process.exitCode = passed ? 0 : blocked ? 3 : 1;

function readInputArtifact(path) {
  const absolute = resolveRepoInputPath(path, "Production-topology input");
  if (!existsSync(absolute)) {
    throw new Error("Production-topology input artifact does not exist");
  }
  return JSON.parse(readFileSync(absolute, "utf8"));
}

function readRepoJson(path, label) {
  const absolute = resolveRepoInputPath(path, label);
  return JSON.parse(readFileSync(absolute, "utf8"));
}

function resolveRepoInputPath(path, label) {
  const absolute = resolve(repoRoot, path);
  const relativePath = relative(repoRoot, absolute);
  if (relativePath.startsWith("..") || relativePath.includes(`..${sep}`)) {
    throw new Error(`${label} must stay inside repository`);
  }
  return absolute;
}

function validateInputArtifact(value) {
  const issues = [];
  if (value.artifact_type !== "hexshield_v1_production_topology_performance_evidence") {
    issues.push("artifact_type must be hexshield_v1_production_topology_performance_evidence");
  }
  if (value.release_candidate_commit !== releaseCandidateStatus.release_commit) {
    issues.push("release_candidate_commit must match evidence/release/release-candidate.json");
  }
  if (!imageDigestsMatch(value.release_candidate_image_digests)) {
    issues.push("release_candidate_image_digests must match evidence/release/release-candidate.json");
  }
  if (!evidenceBundleHashMatches(value.evidence_bundle_hash)) {
    issues.push("evidence_bundle_hash must match evidence/release/release-candidate.json");
  }
  if (value.topology?.profile !== "production-like" || value.topology?.approved !== true) {
    issues.push("topology.profile must be production-like and approved");
  }
  if (value.load_shape?.approved !== true || !positiveNumber(value.load_shape?.requests_per_second)) {
    issues.push("load_shape must include approved true and positive requests_per_second");
  }
  if (!positiveNumber(value.database_pool?.max_connections) ||
      !numberAtLeastZero(value.database_pool?.waiting_count_p95) ||
      !numberBetween(value.database_pool?.saturation_percent_p95, 0, 100)) {
    issues.push("database_pool must include max_connections, waiting_count_p95, and saturation_percent_p95");
  }
  for (const id of ["api", "dashboard", "worker", "xds_sds", "opa", "envoy", "certificate_lifecycle", "protected_path", "soak"]) {
    if (!measurementPassed(value.measurements?.[id])) {
      issues.push(`measurement ${id} must pass with zero errors and p95_ms`);
    }
  }
  for (const id of ["api_restart", "worker_restart", "xds_outage", "sds_outage", "database_failover_or_restart", "backup_restore", "anti_replay", "forward_recovery"]) {
    if (value.failure_cases?.[id] !== true) {
      issues.push(`failure case ${id} must be true`);
    }
  }
  const approvalIssue = validateProductSreApproval(value.approvals);
  if (approvalIssue) {
    issues.push(approvalIssue);
  }
  for (const key of [
    "contains_private_key",
    "contains_token",
    "contains_authorization_header",
    "contains_session_cookie",
    "contains_raw_dns01_value",
    "contains_hsm_pin",
  ]) {
    if (value[key] === true) {
      issues.push(`${key} must be false`);
    }
  }
  return issues;
}

function measurementPassed(value) {
  return value?.status === "PASSED" &&
    Number(value.errors) === 0 &&
    positiveNumber(value.p95_ms);
}

function positiveNumber(value) {
  return Number.isFinite(Number(value)) && Number(value) > 0;
}

function numberAtLeastZero(value) {
  return Number.isFinite(Number(value)) && Number(value) >= 0;
}

function numberBetween(value, min, max) {
  return Number.isFinite(Number(value)) && Number(value) >= min && Number(value) <= max;
}

function nonEmpty(value) {
  return typeof value === "string" && value.trim() !== "";
}

function validateProductSreApproval(approval) {
  if (approval?.product_sre_approved !== true || !hasUsableText(approval?.approver)) {
    return "Product/SRE approval must include approved true and approver";
  }
  const approvedAt = parseApprovalTimestamp(approval.approved_at);
  if (!approvedAt) {
    return "Product/SRE approval must include a valid approved_at timestamp";
  }
  const reviewAt = parseApprovalTimestamp(approval.expiry_or_review_date);
  if (!reviewAt) {
    return "Product/SRE approval must include a valid expiry_or_review_date timestamp";
  }
  if (approvedAt > decisionNow) {
    return "Product/SRE approval approved_at must not be in the future";
  }
  if (reviewAt <= approvedAt) {
    return "Product/SRE approval expiry_or_review_date must be after approved_at";
  }
  if (reviewAt <= decisionNow) {
    return "Product/SRE approval expiry_or_review_date is expired";
  }
  if (!hasApprovalReference(approval)) {
    return "Product/SRE approval must include signature_or_approval_reference";
  }
  if (approval.release_candidate_commit !== releaseCandidateStatus.release_commit) {
    return "Product/SRE approval release_candidate_commit must match evidence/release/release-candidate.json";
  }
  if (!imageDigestsMatch(approval.release_candidate_image_digests)) {
    return "Product/SRE approval release_candidate_image_digests must match evidence/release/release-candidate.json";
  }
  if (!evidenceBundleHashMatches(approval.evidence_bundle_hash)) {
    return "Product/SRE approval evidence_bundle_hash must match evidence/release/release-candidate.json";
  }
  return null;
}

function hasApprovalReference(value) {
  return hasUsableText(value?.signature_or_approval_reference);
}

function hasUsableText(value) {
  const text = String(value ?? "").trim();
  return text.length > 0
    && !/^PENDING(?:_|$)/i.test(text)
    && !/^(?:TBD|TODO|PLACEHOLDER)$/i.test(text);
}

function releaseCandidateReady() {
  return releaseCandidateStatus.release_candidate_created === true
    && isFullGitSha(releaseCandidateStatus.release_commit)
    && Array.isArray(releaseCandidateStatus.image_digests)
    && releaseCandidateStatus.image_digests.length > 0
    && uniqueStrings(releaseCandidateStatus.image_digests)
    && releaseCandidateStatus.image_digests.every(isSha256Digest)
    && isSha256Digest(releaseCandidateStatus.evidence_bundle_hash);
}

function imageDigestsMatch(value) {
  if (!Array.isArray(value) || !Array.isArray(releaseCandidateStatus.image_digests)) {
    return false;
  }
  if (value.length === 0 ||
      releaseCandidateStatus.image_digests.length === 0 ||
      value.length !== releaseCandidateStatus.image_digests.length) {
    return false;
  }
  if (!uniqueStrings(value) || !uniqueStrings(releaseCandidateStatus.image_digests)) {
    return false;
  }
  const actual = value.map((item) => String(item)).sort();
  const expected = releaseCandidateStatus.image_digests.map((item) => String(item)).sort();
  if (!actual.every(isSha256Digest) || !expected.every(isSha256Digest)) {
    return false;
  }
  return actual.every((item, index) => item === expected[index]);
}

function evidenceBundleHashMatches(value) {
  return isSha256Digest(releaseCandidateStatus.evidence_bundle_hash)
    && isSha256Digest(value)
    && value === releaseCandidateStatus.evidence_bundle_hash;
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
    throw new Error("Production-topology decision timestamp must be an ISO-8601 timestamp with an explicit timezone.");
  }
  return timestamp;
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
