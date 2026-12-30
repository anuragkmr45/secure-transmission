#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { validateSecurityBaselineEvidence } from "../evidence/validate-security-baseline.mjs";
import { validateSecurityFindingEvidence } from "../evidence/validate-security-findings.mjs";
import { FINDING_GROUPS, validateFindingEvidence } from "../evidence/validate-findings.mjs";
import {
  containsFixtureRuntimeOrLiveClaim,
  containsFixtureMarker,
  containsRuntimeOrLiveClaim,
  containsUnavailablePassClaim,
  hasNegativeRegressionEvidence,
  hasNegativeRegressionResult,
  isDocumentationPath,
  isImplementationOrTestPath,
} from "../evidence/security-semantics.mjs";
import { canonicalRows, parseCsv, parseTrackerMarkdown, syncTracker } from "./sync.mjs";

const TRACKER_MD = "trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.md";
const TRACKER_CSV = "trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.csv";
const TRACKER_JSON = "trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.json";
const CURRENT_STATE_JSON = "evidence/execution/CURRENT_STATE.json";
const DOCUMENT_STATUS_INDEX = "docs/architecture/DOCUMENT_STATUS_INDEX.md";

const ALLOWED_STATUSES = new Set([
  "NOT_STARTED",
  "IN_PROGRESS",
  "IMPLEMENTED",
  "VERIFYING",
  "FAILED_VERIFICATION",
  "DONE_DEV_VERIFIED",
  "DONE_QA_VERIFIED",
  "BLOCKED",
  "DEFERRED",
]);

const ALLOWED_VERIFICATION = new Set(["NONE", "DEV_PARTIAL", "DEV_FULL", "QA_PENDING", "QA_FULL", "BLOCKED"]);
const ALLOWED_QA = new Set(["QA_PENDING", "QA_FULL", "BLOCKED"]);
const DONE_TRACKER_STATUSES = new Set(["DONE_DEV_VERIFIED", "DONE_QA_VERIFIED"]);
const TRACKED_SECURITY_SEVERITIES = new Set(["P0_CRITICAL", "P1_HIGH", "P2_MEDIUM"]);
const TRACKER_REQUIRED_SECURITY_STATUSES = new Set([
  "CONFIRMED",
  "FIX_PLANNED",
  "FIXING",
  "FIXED_PENDING_RETEST",
  "RETESTING",
  "REOPENED",
  // Current HexShield lifecycle names equivalent to the review-gate terms above.
  "FIXED_DEV",
  "INDEPENDENT_RETEST",
  "RETEST_FAILED",
  "RETEST_PASSED",
  "ACCEPTED_RISK",
  "CLOSED",
]);
const TERMINAL_SECURITY_STATUSES = new Set([
  "FALSE_POSITIVE",
  "NOT_APPLICABLE",
  "ACCEPTED_RISK",
  "CLOSED",
]);
const NON_REMEDIATION_SECURITY_STATUSES = new Set([
  "FALSE_POSITIVE",
  "NOT_APPLICABLE",
  "ACCEPTED_RISK",
]);
const SECURITY_TRACKER_RESULT_FIELDS = [
  "Verification level",
  "QA status",
  "Tests passed",
  "Security checks",
  "User perspective check",
  "Notes",
];

const REQUIRED_HEADERS = [
  "Row ID",
  "Slice ID",
  "Feature",
  "User story",
  "Implementation status",
  "Verification level",
  "QA status",
  "Tests required",
  "Tests passed",
  "Security checks",
  "User perspective check",
  "Docs updated",
  "Evidence files",
  "Commit hash",
  "Notes",
];

const REQUIRED_MANIFEST_FLAGS = [
  "contains_fixture_evidence",
  "contains_live_hexdns_evidence",
  "contains_runtime_envoy_evidence",
  "contains_black_box_qa",
  "contains_human_qa_signoff",
  "contains_manual_dns_verification",
  "contains_human_uat_signoff",
  "contains_production_hardware_custody_evidence",
  "production_gate_eligible",
];

const RETIRED_DNS_PRODUCT_NAME = ["Aegis", "DNS"].join("");
const RETIRED_NAME_SCAN_EXCLUDES = new Set([
  "trackers/hexshield_dev_verification_tracker.xlsx",
]);
const STALE_DOCUMENT_STATUS_PHRASES = [
  "Old-name DNS",
  "Active code rename pending",
  "docs validation pending",
  "Detailed per-file reconciliation pending",
  "Later runtime ops runbooks pending",
];

function sameRows(left, right) {
  return JSON.stringify(canonicalRows(left)) === JSON.stringify(canonicalRows(right));
}

function extractFeatureManifestPaths(row) {
  return row["Evidence files"]
    .split(";")
    .map((part) => part.trim().replaceAll("`", ""))
    .filter((part) => part.startsWith("evidence/features/") && part.endsWith(".json"));
}

function extractFindingEvidencePaths(row) {
  return row["Evidence files"]
    .split(";")
    .map((part) => part.trim().replaceAll("`", ""))
    .filter((part) => /^evidence\/(security|reliability|performance)\/[^/]+\.json$/.test(part));
}

function extractReferencedPaths(row) {
  return row["Evidence files"]
    .split(";")
    .map((part) => part.trim().replaceAll("`", ""))
    .filter((part) => looksLikeRepositoryPath(part));
}

function looksLikeRepositoryPath(value) {
  if (!value || value.includes("*") || value.includes(" ")) {
    return false;
  }
  return /^(AGENTS\.md|README\.md|WORK_QUEUE\.md|IMPLEMENTATION_STATUS\.md|cmd\/|deploy\/|docs\/|evidence\/|examples\/|internal\/|kubernetes\/|migrations\/|package\.json|proto\/|schemas\/|scripts\/|services\/|test\/|trackers\/)/.test(value);
}

function extractCommitReferences(value) {
  if (/^(N\/A|Not committed|Pending|No git|)$/i.test(value.trim())) {
    return [];
  }
  return value.match(/\b[0-9a-f]{7,40}\b/gi) ?? [];
}

export function hasPendingCommitPlaceholder(value) {
  return /\bPENDING_COMMIT\b/i.test(String(value ?? ""));
}

function commitExists(commit) {
  try {
    execFileSync("git", ["cat-file", "-e", `${commit}^{commit}`], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function commitIsAncestor(commit, head = "HEAD") {
  try {
    execFileSync("git", ["merge-base", "--is-ancestor", commit, head], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function validateHexDnsSnapshot(issues) {
  const currentStatePath = CURRENT_STATE_JSON;
  if (!existsSync(resolve(currentStatePath))) {
    issues.push("missing evidence/execution/CURRENT_STATE.json");
    return;
  }
  const currentState = JSON.parse(readFileSync(resolve(currentStatePath), "utf8"));
  const snapshot = currentState.external_contract_snapshots?.hexdns;
  if (!snapshot) {
    issues.push("CURRENT_STATE lacks external_contract_snapshots.hexdns");
    return;
  }
  for (const path of [snapshot.path, snapshot.summary, snapshot.diff].filter(Boolean)) {
    if (!existsSync(resolve(path))) {
      issues.push(`HexDNS snapshot references missing file ${path}`);
    }
  }
  if (snapshot.summary && existsSync(resolve(snapshot.summary))) {
    const summary = JSON.parse(readFileSync(resolve(snapshot.summary), "utf8"));
    if (summary.hexdns_source?.commit !== snapshot.commit) {
      issues.push("HexDNS current-state snapshot commit disagrees with contract-summary.json");
    }
    if (summary.contains_live_hexdns_evidence === true) {
      issues.push("HexDNS contract summary must not claim live HexDNS evidence");
    }
  }
  if (snapshot.diff && existsSync(resolve(snapshot.diff))) {
    const diff = JSON.parse(readFileSync(resolve(snapshot.diff), "utf8"));
    if (diff.current_pinned_snapshot?.commit !== snapshot.commit) {
      issues.push("HexDNS current-state snapshot commit disagrees with contract-diff.json");
    }
  }
}

function validateCurrentState(issues) {
  if (!existsSync(resolve(CURRENT_STATE_JSON))) {
    issues.push(`missing ${CURRENT_STATE_JSON}`);
    return;
  }
  const currentState = JSON.parse(readFileSync(resolve(CURRENT_STATE_JSON), "utf8"));
  if (!currentState.repository_commit) {
    issues.push("CURRENT_STATE lacks repository_commit");
  } else if (!commitExists(currentState.repository_commit)) {
    issues.push(`CURRENT_STATE repository_commit ${currentState.repository_commit} does not exist`);
  }
  if (currentState.repository_commit && commitExists(currentState.repository_commit) && !commitIsAncestor(currentState.repository_commit)) {
    issues.push(`CURRENT_STATE repository_commit ${currentState.repository_commit} is not an ancestor of HEAD`);
  }
  const porcelain = execFileSync("git", ["status", "--porcelain"], { encoding: "utf8" }).trim();
  const statusText = String(currentState.working_tree_status ?? "");
  if (!porcelain && /dirty/i.test(statusText)) {
    issues.push("CURRENT_STATE working_tree_status says dirty while git status is clean");
  }
}

function validateDocumentStatusIndex(issues) {
  if (!existsSync(resolve(DOCUMENT_STATUS_INDEX))) {
    issues.push(`missing ${DOCUMENT_STATUS_INDEX}`);
    return;
  }
  const text = readFileSync(resolve(DOCUMENT_STATUS_INDEX), "utf8");
  for (const phrase of STALE_DOCUMENT_STATUS_PHRASES) {
    if (text.includes(phrase)) {
      issues.push(`${DOCUMENT_STATUS_INDEX}: stale document-status phrase remains: ${phrase}`);
    }
  }
  if (!text.includes("HexDNS DNS-01")) {
    issues.push(`${DOCUMENT_STATUS_INDEX}: HexDNS DNS-01 status is missing`);
  }
  if (!text.includes("CSV/JSON mirrors")) {
    issues.push(`${DOCUMENT_STATUS_INDEX}: tracker CSV/JSON mirror authority is missing`);
  }
}

function validateRetiredDnsProductName(issues) {
  const files = execFileSync("git", ["ls-files"], { encoding: "utf8" })
    .split("\n")
    .filter(Boolean)
    .filter((file) => !RETIRED_NAME_SCAN_EXCLUDES.has(file));
  for (const file of files) {
    const text = readFileSync(resolve(file), "utf8");
    if (text.includes(RETIRED_DNS_PRODUCT_NAME)) {
      issues.push(`${file}: retired DNS product name appears in active tracked text`);
    }
  }
}

export function validateSecurityFindingTrackerReconciliation({
  trackerRows = [],
  securityFindings = [],
} = {}) {
  const issues = [];
  const rows = Array.isArray(trackerRows) ? trackerRows : [];
  const findings = Array.isArray(securityFindings) ? securityFindings : [];
  const findingsById = new Map(
    findings
      .filter((finding) => /^HS-SEC-\d{4}$/.test(String(finding?.finding_id ?? "")))
      .map((finding) => [String(finding.finding_id), finding]),
  );

  for (const finding of findings) {
    const findingId = String(finding?.finding_id ?? "");
    const severity = String(finding?.severity ?? "");
    const status = String(finding?.status ?? "");
    if (!/^HS-SEC-\d{4}$/.test(findingId)) {
      continue;
    }
    const dedicatedRows = rows.filter((row) => String(row?.["Row ID"] ?? "") === findingId);
    const relatedRows = rows.filter((row) => trackerRowReferencesSecurityFinding(row, findingId));
    if (
      TRACKED_SECURITY_SEVERITIES.has(severity) &&
      TRACKER_REQUIRED_SECURITY_STATUSES.has(status) &&
      dedicatedRows.length === 0
    ) {
      issues.push(`${findingId}: ${severity} finding in ${status} status requires a dedicated tracker row`);
    }
    if (
      !TERMINAL_SECURITY_STATUSES.has(status) &&
      relatedRows.some((row) => DONE_TRACKER_STATUSES.has(String(row["Implementation status"] ?? "")))
    ) {
      issues.push(`${findingId}: tracker row cannot be DONE while finding status is ${status}`);
    }
  }

  for (const row of rows.filter(isSecurityCampaignTrackerRow)) {
    validateSecurityTrackerClaims(row, issues);
    if (isDoneSecurityRemediationRow(row, findingsById)) {
      validateDoneSecurityRemediationEvidence(row, issues);
    }
  }

  const maturityBlockers = findings.filter(isSecurityMaturityBlocker);
  if (maturityBlockers.length > 0) {
    const blockerIds = maturityBlockers
      .map((finding) => String(finding.finding_id ?? ""))
      .filter((findingId) => /^HS-SEC-\d{4}$/.test(findingId))
      .sort()
      .join(", ");
    for (const row of rows.filter(isSecurityMaturityOrCampaignClosureClaim)) {
      issues.push(`${row["Row ID"]}: security maturity or campaign closure is blocked by ${blockerIds}`);
    }
  }

  return issues;
}

function isSecurityCampaignTrackerRow(row) {
  return /^(?:SEC-M[1-4]|HS-SEC-\d{4})$/.test(String(row?.["Row ID"] ?? ""));
}

function validateSecurityTrackerClaims(row, issues) {
  const rowId = String(row["Row ID"] ?? "");
  const fixtureBacked = [
    "Tests required",
    ...SECURITY_TRACKER_RESULT_FIELDS,
    "Evidence files",
  ].some((field) => containsFixtureMarker(row[field]));
  for (const field of SECURITY_TRACKER_RESULT_FIELDS) {
    const value = String(row[field] ?? "");
    if (containsUnavailablePassClaim(value)) {
      issues.push(`${rowId}: ${field} represents unavailable scanner tooling as passed`);
    }
    if (
      containsFixtureRuntimeOrLiveClaim(value) ||
      (fixtureBacked && containsRuntimeOrLiveClaim(value))
    ) {
      issues.push(`${rowId}: ${field} represents mock or fixture evidence as runtime, live, production, or QA_FULL evidence`);
    }
  }
}

function isDoneSecurityRemediationRow(row, findingsById) {
  if (!DONE_TRACKER_STATUSES.has(String(row?.["Implementation status"] ?? ""))) {
    return false;
  }
  const rowId = String(row?.["Row ID"] ?? "");
  if (["SEC-M3", "SEC-M4"].includes(rowId)) {
    return true;
  }
  if (!/^HS-SEC-\d{4}$/.test(rowId)) {
    return false;
  }
  const findingStatus = String(findingsById.get(rowId)?.status ?? "");
  return !NON_REMEDIATION_SECURITY_STATUSES.has(findingStatus);
}

function validateDoneSecurityRemediationEvidence(row, issues) {
  const rowId = String(row["Row ID"] ?? "");
  if (!hasNegativeRegressionEvidence(row["Tests required"])) {
    issues.push(`${rowId}: DONE security remediation requires an explicit negative regression reference in Tests required`);
  }
  if (!hasNegativeRegressionResult(row["Tests passed"])) {
    issues.push(`${rowId}: DONE security remediation requires an explicit executed negative regression result in Tests passed`);
  }

  const evidencePaths = String(row["Evidence files"] ?? "")
    .split(";")
    .map((part) => part.trim().replaceAll("`", ""))
    .filter(looksLikeRepositoryPath);
  if (!evidencePaths.some(isImplementationOrTestPath)) {
    const targetKind = evidencePaths.some(isDocumentationPath)
      ? "target documentation cannot serve as implementation proof"
      : "an implementation or test path is required as implementation proof";
    issues.push(`${rowId}: DONE security remediation ${targetKind} in Evidence files`);
  }
}

function trackerRowReferencesSecurityFinding(row, findingId) {
  if (String(row?.["Row ID"] ?? "") === findingId) {
    return true;
  }
  const evidencePaths = String(row?.["Evidence files"] ?? "")
    .split(";")
    .map((part) => part.trim().replaceAll("`", ""));
  return evidencePaths.includes(`evidence/security/findings/${findingId}.json`);
}

function isSecurityMaturityBlocker(finding) {
  const findingId = String(finding?.finding_id ?? "");
  const severity = String(finding?.severity ?? "");
  const status = String(finding?.status ?? "");
  if (!/^HS-SEC-\d{4}$/.test(findingId)) {
    return false;
  }
  if (["FALSE_POSITIVE", "NOT_APPLICABLE", "CLOSED"].includes(status)) {
    return false;
  }
  if (["P0_CRITICAL", "P1_HIGH"].includes(severity)) {
    return true;
  }
  return severity === "P2_MEDIUM" && status !== "ACCEPTED_RISK";
}

function isSecurityMaturityOrCampaignClosureClaim(row) {
  if (!DONE_TRACKER_STATUSES.has(String(row?.["Implementation status"] ?? ""))) {
    return false;
  }
  const rowId = String(row?.["Row ID"] ?? "");
  if (["SEC-M3", "SEC-M4"].includes(rowId)) {
    return true;
  }
  const feature = String(row?.Feature ?? "");
  return /(?:local security maturity|security campaign closure|all security findings closed)/i.test(feature);
}

export function validateTracker() {
  const issues = [];
  const markdown = parseTrackerMarkdown(readFileSync(resolve(TRACKER_MD), "utf8"));
  const csv = parseCsv(readFileSync(resolve(TRACKER_CSV), "utf8"));
  const json = JSON.parse(readFileSync(resolve(TRACKER_JSON), "utf8"));
  const generated = syncTracker({ write: false });

  if (JSON.stringify(markdown.headers) !== JSON.stringify(REQUIRED_HEADERS)) {
    issues.push("tracker markdown header does not match required schema");
  }
  if (JSON.stringify(csv.headers) !== JSON.stringify(REQUIRED_HEADERS)) {
    issues.push("tracker CSV header does not match required schema");
  }
  if (!sameRows(markdown.rows, csv.rows)) {
    issues.push("tracker Markdown and CSV rows disagree; run scripts/tracker/sync.mjs");
  }
  if (!sameRows(markdown.rows, json)) {
    issues.push("tracker Markdown and JSON rows disagree; run scripts/tracker/sync.mjs");
  }
  if (readFileSync(resolve(TRACKER_CSV), "utf8") !== generated.csv) {
    issues.push("tracker CSV is not the deterministic sync output");
  }
  if (readFileSync(resolve(TRACKER_JSON), "utf8") !== generated.json) {
    issues.push("tracker JSON is not the deterministic sync output");
  }
  validateHexDnsSnapshot(issues);
  validateCurrentState(issues);
  validateDocumentStatusIndex(issues);
  validateRetiredDnsProductName(issues);
  const findingEvidence = validateFindingEvidence();
  issues.push(...findingEvidence.issues.map((issue) => `finding evidence: ${issue}`));
  const securityBaselineEvidence = validateSecurityBaselineEvidence();
  issues.push(...securityBaselineEvidence.issues.map((issue) => `security baseline evidence: ${issue}`));
  const securityFindingEvidence = validateSecurityFindingEvidence();
  issues.push(...securityFindingEvidence.issues.map((issue) => `security finding evidence: ${issue}`));
  issues.push(...validateSecurityFindingTrackerReconciliation({
    trackerRows: markdown.rows,
    securityFindings: securityFindingEvidence.summaries,
  }).map((issue) => `security finding tracker: ${issue}`));

  const rowIds = new Set();
  const referencedFindingEvidence = new Set();
  for (const row of markdown.rows) {
    const rowId = row["Row ID"];
    if (!rowId) {
      issues.push("tracker row missing Row ID");
      continue;
    }
    if (rowIds.has(rowId)) {
      issues.push(`duplicate tracker Row ID ${rowId}`);
    }
    rowIds.add(rowId);

    if (!ALLOWED_STATUSES.has(row["Implementation status"])) {
      issues.push(`${rowId}: invalid implementation status ${row["Implementation status"]}`);
    }
    if (!ALLOWED_VERIFICATION.has(row["Verification level"])) {
      issues.push(`${rowId}: invalid verification level ${row["Verification level"]}`);
    }
    if (!ALLOWED_QA.has(row["QA status"])) {
      issues.push(`${rowId}: invalid QA status ${row["QA status"]}`);
    }
    if (row["Implementation status"] === "DONE_DEV_VERIFIED" && row["Tests passed"].match(/^(Not run|TBD|)$/i)) {
      issues.push(`${rowId}: DONE_DEV_VERIFIED lacks passing developer test evidence`);
    }
    if (row["Implementation status"] === "DONE_QA_VERIFIED" && row["QA status"] !== "QA_FULL") {
      issues.push(`${rowId}: DONE_QA_VERIFIED requires QA_FULL`);
    }
    if (row["Verification level"] === "QA_FULL" && /skipped|required skipped/i.test(row["Tests passed"])) {
      issues.push(`${rowId}: QA_FULL cannot contain required skipped tests`);
    }
    if (hasPendingCommitPlaceholder(row["Commit hash"])) {
      issues.push(`${rowId}: commit hash must be a reachable commit, not PENDING_COMMIT`);
    }
    for (const commit of extractCommitReferences(row["Commit hash"])) {
      if (!commitExists(commit)) {
        issues.push(`${rowId}: commit reference ${commit} does not exist`);
      }
    }
    for (const referencedPath of extractReferencedPaths(row)) {
      if (!existsSync(resolve(referencedPath))) {
        issues.push(`${rowId}: referenced evidence path ${referencedPath} does not exist`);
      }
    }
    for (const findingPath of extractFindingEvidencePaths(row)) {
      referencedFindingEvidence.add(findingPath);
      const finding = JSON.parse(readFileSync(resolve(findingPath), "utf8"));
      if (finding.status === "CLOSED" && row["Implementation status"] !== "DONE_DEV_VERIFIED") {
        issues.push(`${rowId}: closed finding evidence requires DONE_DEV_VERIFIED tracker status`);
      }
      if (finding.status === "OPEN" && row["Implementation status"] === "DONE_DEV_VERIFIED") {
        issues.push(`${rowId}: open finding evidence cannot have DONE_DEV_VERIFIED tracker status`);
      }
    }

    const manifests = extractFeatureManifestPaths(row);
    if (rowId.startsWith("CP-") && manifests.length === 0) {
      issues.push(`${rowId}: active control-plane row must link an evidence/features manifest`);
    }
    for (const manifestPath of manifests) {
      if (!existsSync(resolve(manifestPath))) {
        issues.push(`${rowId}: missing evidence manifest ${manifestPath}`);
        continue;
      }
      const manifest = JSON.parse(readFileSync(resolve(manifestPath), "utf8"));
      if (manifest.row_id !== rowId) {
        issues.push(`${rowId}: evidence manifest row_id mismatch in ${manifestPath}`);
      }
      if (!manifest.verified_at) {
        issues.push(`${rowId}: evidence manifest lacks verified_at`);
      }
      if (hasPendingCommitPlaceholder(manifest.implementation_commit) || hasPendingCommitPlaceholder(manifest.commit)) {
        issues.push(`${rowId}: evidence manifest ${manifestPath} must not contain PENDING_COMMIT`);
      }
      if (manifest.production_gate_eligible === true && manifest.contains_mock_only_evidence === true) {
        issues.push(`${rowId}: mock-only evidence cannot be production-gate eligible`);
      }
      for (const flag of REQUIRED_MANIFEST_FLAGS) {
        if (typeof manifest[flag] !== "boolean") {
          issues.push(`${rowId}: evidence manifest ${manifestPath} must define boolean ${flag}`);
        }
      }
      if (manifest.contains_fixture_evidence === true && manifest.contains_live_hexdns_evidence === true) {
        issues.push(`${rowId}: fixture evidence cannot also be live HexDNS evidence`);
      }
      if (manifest.contains_human_qa_signoff === true && manifest.qa_status !== "QA_FULL") {
        issues.push(`${rowId}: human QA signoff requires QA_FULL status in evidence manifest`);
      }
      if (manifest.qa_status === "QA_FULL" && manifest.contains_human_qa_signoff !== true) {
        issues.push(`${rowId}: QA_FULL evidence manifest requires human QA signoff`);
      }
      if (manifest.contains_human_uat_signoff === true && manifest.qa_status !== "QA_FULL") {
        issues.push(`${rowId}: human UAT signoff requires QA_FULL status in evidence manifest`);
      }
      if (manifest.production_gate_eligible === true && manifest.contains_live_hexdns_evidence !== true) {
        issues.push(`${rowId}: production-gate eligible evidence requires live HexDNS evidence flag`);
      }
      if (manifest.production_gate_eligible === true && manifest.contains_production_hardware_custody_evidence !== true) {
        issues.push(`${rowId}: production-gate eligible evidence requires production hardware custody evidence flag`);
      }
      if (manifest.evidence_safety?.fixture_called_live_hexdns === true) {
        issues.push(`${rowId}: evidence safety reports fixture evidence called live HexDNS evidence`);
      }
      if (manifest.evidence_safety?.manual_dns_called_automated === true) {
        issues.push(`${rowId}: evidence safety reports manual DNS called automated DNS`);
      }
      if (manifest.evidence_safety?.manual_dns_called_automated_dns === true) {
        issues.push(`${rowId}: evidence safety reports manual DNS called automated DNS`);
      }
      if (manifest.evidence_safety?.human_signoff_invented === true) {
        issues.push(`${rowId}: evidence safety reports invented human signoff`);
      }
      if (manifest.evidence_safety?.production_readiness_claimed === true) {
        issues.push(`${rowId}: evidence safety reports production readiness claimed`);
      }
    }
  }

  for (const [group, findingIds] of Object.entries(FINDING_GROUPS)) {
    for (const findingId of findingIds) {
      const path = `evidence/${group}/${findingId}.json`;
      if (!referencedFindingEvidence.has(path)) {
        issues.push(`finding evidence ${path} is not referenced by a tracker row`);
      }
    }
  }

  return {
    ok: issues.length === 0,
    rows: markdown.rows.length,
    issues,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const result = validateTracker();
  console.log(JSON.stringify(result, null, 2));
  process.exitCode = result.ok ? 0 : 1;
}
