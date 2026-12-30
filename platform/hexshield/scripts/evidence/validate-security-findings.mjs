#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import {
  existsSync,
  lstatSync,
  readFileSync,
  readdirSync,
} from "node:fs";
import { basename, resolve } from "node:path";
import { pathToFileURL } from "node:url";

import {
  containsFixtureRuntimeOrLiveClaim,
  containsFixtureMarker,
  containsRuntimeOrLiveClaim,
  containsUnavailablePassClaim,
  hasNegativeRegressionEvidence,
  hasNegativeRegressionResult,
  isDocumentationPath,
  isImplementationOrTestPath,
} from "./security-semantics.mjs";

const EVIDENCE_DIRECTORY = "evidence/security/findings";
const SCHEMA_URL = new URL("../../schemas/security-finding-evidence.schema.json", import.meta.url);
const MAX_EVIDENCE_BYTES = 256 * 1024;
const FINDING_ID_PATTERN = /^HS-SEC-[0-9]{4}$/;
const COMMIT_PATTERN = /^[0-9a-f]{7,40}$/;

export const SECURITY_FINDING_SCHEMA = Object.freeze(
  JSON.parse(readFileSync(SCHEMA_URL, "utf8")),
);
export const REQUIRED_SECURITY_FINDING_FIELDS = Object.freeze([
  ...SECURITY_FINDING_SCHEMA.required,
]);
export const SECURITY_FINDING_CLASSIFICATIONS = Object.freeze([
  ...SECURITY_FINDING_SCHEMA.properties.classification.enum,
]);
export const SECURITY_FINDING_SEVERITIES = Object.freeze([
  ...SECURITY_FINDING_SCHEMA.properties.severity.enum,
]);
export const SECURITY_FINDING_STATUSES = Object.freeze([
  ...SECURITY_FINDING_SCHEMA.properties.status.enum,
]);

const CLASSIFICATIONS = new Set(SECURITY_FINDING_CLASSIFICATIONS);
const SEVERITIES = new Set(SECURITY_FINDING_SEVERITIES);
const STATUSES = new Set(SECURITY_FINDING_STATUSES);
const ARRAY_FIELDS = new Set([
  "affected_assets",
  "affected_components",
  "cwe",
  "capec",
  "owasp_asvs",
  "owasp_api_top10",
  "wstg",
  "stride",
  "mitre_attack",
  "attack_preconditions",
  "deployment_assumptions",
  "reproduction_commands",
  "affected_paths",
  "tests_required",
  "fix_commits",
  "retest_commands",
  "retest_results",
  "regression_results",
  "external_blockers",
]);
const OPTIONAL_ARRAY_FIELDS = new Set(["mitre_attack"]);
const COMMAND_FIELDS = new Set(["reproduction_commands", "retest_commands"]);
const CVSS_REQUIRED_CLASSIFICATIONS = new Set([
  "CONFIRMED_VULNERABILITY",
  "CONFIRMED_SECURITY_WEAKNESS",
  "MISCONFIGURATION",
  "SUPPLY_CHAIN_FINDING",
]);
const CVSS_OPTIONAL_WITH_RATIONALE_CLASSIFICATIONS = new Set([
  "CONFIRMED_RELIABILITY_DEFECT",
  "CONFIRMED_AVAILABILITY_WEAKNESS",
]);
const CONFIRMED_OR_LATER = new Set([
  "CONFIRMED",
  "FIX_PLANNED",
  "FIXING",
  "FIXED_DEV",
  "INDEPENDENT_RETEST",
  "RETEST_FAILED",
  "RETEST_PASSED",
  "ACCEPTED_RISK",
  "CLOSED",
]);
const FIXED_OR_LATER = new Set([
  "FIXED_DEV",
  "INDEPENDENT_RETEST",
  "RETEST_FAILED",
  "RETEST_PASSED",
  "CLOSED",
]);
const INDEPENDENT_RETEST_STATUSES = new Set([
  "INDEPENDENT_RETEST",
  "RETEST_FAILED",
  "RETEST_PASSED",
  "CLOSED",
]);
const CONCLUSION_STATUSES = new Set([
  "CONFIRMED",
  "FALSE_POSITIVE",
  "NOT_APPLICABLE",
  "FIX_PLANNED",
  "FIXING",
  "FIXED_DEV",
  "INDEPENDENT_RETEST",
  "RETEST_FAILED",
  "RETEST_PASSED",
  "BLOCKED_EXTERNAL",
  "ACCEPTED_RISK",
  "REOPENED",
  "CLOSED",
]);
const ALLOWED_TRANSITIONS = new Map([
  ["SUSPECTED", new Set(["REPRODUCING"])],
  ["REPRODUCING", new Set(["CONFIRMED", "FALSE_POSITIVE", "NOT_APPLICABLE", "BLOCKED_EXTERNAL"])],
  ["CONFIRMED", new Set(["FIX_PLANNED", "BLOCKED_EXTERNAL", "ACCEPTED_RISK", "REOPENED"])],
  ["FIX_PLANNED", new Set(["FIXING", "BLOCKED_EXTERNAL", "ACCEPTED_RISK", "REOPENED"])],
  ["FIXING", new Set(["FIXED_DEV", "BLOCKED_EXTERNAL", "REOPENED"])],
  ["FIXED_DEV", new Set(["INDEPENDENT_RETEST", "BLOCKED_EXTERNAL", "REOPENED"])],
  ["INDEPENDENT_RETEST", new Set(["RETEST_FAILED", "RETEST_PASSED", "BLOCKED_EXTERNAL", "REOPENED"])],
  ["RETEST_FAILED", new Set(["FIXING", "BLOCKED_EXTERNAL", "REOPENED"])],
  ["RETEST_PASSED", new Set(["CLOSED", "REOPENED"])],
  ["BLOCKED_EXTERNAL", new Set(["REPRODUCING", "CONFIRMED", "FIX_PLANNED", "FIXING", "INDEPENDENT_RETEST", "REOPENED"])],
  ["FALSE_POSITIVE", new Set(["REOPENED"])],
  ["NOT_APPLICABLE", new Set(["REOPENED"])],
  ["ACCEPTED_RISK", new Set(["REOPENED"])],
  ["REOPENED", new Set(["REPRODUCING", "BLOCKED_EXTERNAL"])],
  ["CLOSED", new Set(["REOPENED"])],
]);
const LIFECYCLE_PREREQUISITES = new Map([
  ["CONFIRMED", ["REPRODUCING", "CONFIRMED"]],
  ["FIX_PLANNED", ["REPRODUCING", "CONFIRMED", "FIX_PLANNED"]],
  ["FIXING", ["REPRODUCING", "CONFIRMED", "FIX_PLANNED", "FIXING"]],
  ["FIXED_DEV", ["REPRODUCING", "CONFIRMED", "FIX_PLANNED", "FIXING", "FIXED_DEV"]],
  ["INDEPENDENT_RETEST", ["REPRODUCING", "CONFIRMED", "FIX_PLANNED", "FIXING", "FIXED_DEV", "INDEPENDENT_RETEST"]],
  ["RETEST_FAILED", ["REPRODUCING", "CONFIRMED", "FIX_PLANNED", "FIXING", "FIXED_DEV", "INDEPENDENT_RETEST", "RETEST_FAILED"]],
  ["RETEST_PASSED", ["REPRODUCING", "CONFIRMED", "FIX_PLANNED", "FIXING", "FIXED_DEV", "INDEPENDENT_RETEST", "RETEST_PASSED"]],
  ["ACCEPTED_RISK", ["REPRODUCING", "CONFIRMED", "ACCEPTED_RISK"]],
  ["CLOSED", ["REPRODUCING", "CONFIRMED", "FIX_PLANNED", "FIXING", "FIXED_DEV", "INDEPENDENT_RETEST", "RETEST_PASSED", "CLOSED"]],
]);
const CVSS_BASE_VALUES = new Map([
  ["AV", new Set(["N", "A", "L", "P"])],
  ["AC", new Set(["L", "H"])],
  ["AT", new Set(["N", "P"])],
  ["PR", new Set(["N", "L", "H"])],
  ["UI", new Set(["N", "P", "A"])],
  ["VC", new Set(["H", "L", "N"])],
  ["VI", new Set(["H", "L", "N"])],
  ["VA", new Set(["H", "L", "N"])],
  ["SC", new Set(["H", "L", "N"])],
  ["SI", new Set(["H", "L", "N"])],
  ["SA", new Set(["H", "L", "N"])],
]);
const HIGH_CONFIDENCE_SECRET_PATTERNS = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/,
  /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@/i,
];
const SENSITIVE_ASSIGNMENT_PATTERN = /\b([A-Za-z0-9_]*(?:PASSWORD|PASSWD|TOKEN|CLIENT_SECRET|API_KEY|SECRET|CHALLENGE_VALUE|RAW_ACME_TXT|RAW_DNS01_VALUE)[A-Za-z0-9_]*)\s*(?:=|:)\s*(?:"([^"]*)"|'([^']*)'|([^\s,;]+))/gi;
const AUTHORIZATION_PATTERN = /\bAuthorization\s*:\s*(?:Bearer|Basic)\s+([^\s"',;]+)/gi;
const COOKIE_PATTERN = /\b(?:Cookie|Set-Cookie)\s*:\s*([^\r\n]+)/gi;
const SCANNER_COMMAND_PATTERN = /(?:\bnpm\s+audit\b|\bsemgrep\b|\bgitleaks\b|\btrufflehog\b|\btrivy\b|\bgrype\b|\bosv-scanner\b|\bdocker\s+scout\b|\bsyft\b|\bsecret-scan\b)/i;

export function validateSecurityFindingEvidence({
  root = process.cwd(),
  commitExists = repositoryCommitExists,
  requireDirectory = true,
  requireFindings = true,
  now = Date.now(),
} = {}) {
  const issues = [];
  const summaries = [];
  const validationTime = normalizeValidationTime(now);
  const directory = resolve(root, EVIDENCE_DIRECTORY);
  if (!existsSync(directory)) {
    if (requireDirectory) {
      issues.push(`missing security finding evidence directory ${EVIDENCE_DIRECTORY}`);
    }
    return resultFor(0, issues, summaries);
  }

  const files = readdirSync(directory, { withFileTypes: true })
    .filter((entry) => entry.name.endsWith(".json"))
    .sort((left, right) => left.name.localeCompare(right.name));
  if (requireFindings && files.length === 0) {
    issues.push(`${EVIDENCE_DIRECTORY}: at least one HS-SEC finding is required`);
  }

  const findingIds = new Set();
  let findings = 0;
  for (const entry of files) {
    const relativePath = `${EVIDENCE_DIRECTORY}/${entry.name}`;
    const expectedId = basename(entry.name, ".json");
    if (!FINDING_ID_PATTERN.test(expectedId)) {
      issues.push(`${relativePath}: file name must use HS-SEC-XXXX.json`);
    }
    if (!entry.isFile() || entry.isSymbolicLink()) {
      issues.push(`${relativePath}: evidence must be a regular file, not a link`);
      continue;
    }

    const path = resolve(directory, entry.name);
    const file = lstatSync(path);
    if (file.size > MAX_EVIDENCE_BYTES) {
      issues.push(`${relativePath}: evidence exceeds the 256 KiB sanitized-evidence limit`);
      continue;
    }

    let finding;
    try {
      finding = JSON.parse(readFileSync(path, "utf8"));
    } catch {
      issues.push(`${relativePath}: invalid JSON`);
      continue;
    }
    findings += 1;
    if (isPlainObject(finding)) {
      summaries.push({
        finding_id: typeof finding.finding_id === "string" ? finding.finding_id : expectedId,
        classification: typeof finding.classification === "string" ? finding.classification : "",
        severity: typeof finding.severity === "string" ? finding.severity : "",
        status: typeof finding.status === "string" ? finding.status : "",
        evidence_path: relativePath,
        affected_paths: arrayValue(finding.affected_paths),
        fix_commits: arrayValue(finding.fix_commits),
        tests_required: arrayValue(finding.tests_required),
        regression_results: arrayValue(finding.regression_results),
      });
    }
    validateFinding({
      finding,
      expectedId,
      path: relativePath,
      findingIds,
      commitExists,
      validationTime,
      issues,
    });
  }

  return resultFor(findings, issues, summaries);
}

function validateFinding({ finding, expectedId, path, findingIds, commitExists, validationTime, issues }) {
  if (!isPlainObject(finding)) {
    issues.push(`${path}: finding evidence must be a JSON object`);
    return;
  }

  for (const field of REQUIRED_SECURITY_FINDING_FIELDS) {
    if (!Object.hasOwn(finding, field)) {
      issues.push(`${path}: missing required field ${field}`);
    }
  }

  if (typeof finding.finding_id !== "string" || !FINDING_ID_PATTERN.test(finding.finding_id)) {
    issues.push(`${path}: finding_id must use HS-SEC-XXXX`);
  } else {
    if (finding.finding_id !== expectedId) {
      issues.push(`${path}: finding_id must match its file name`);
    }
    if (findingIds.has(finding.finding_id)) {
      issues.push(`${path}: finding_id duplicates another evidence record`);
    }
    findingIds.add(finding.finding_id);
  }

  validateScalarFields(finding, path, issues);
  validateArrayFields(finding, path, issues);
  validateCvss(finding, path, issues);
  validateLifecycle(finding, path, commitExists, validationTime, issues);
  validateEvidenceClaims(finding, path, issues);
  validateSanitization(finding, path, issues);
}

function validateScalarFields(finding, path, issues) {
  for (const field of REQUIRED_SECURITY_FINDING_FIELDS) {
    if (ARRAY_FIELDS.has(field) || ["cvss_score", "lifecycle_history"].includes(field)) {
      continue;
    }
    if (Object.hasOwn(finding, field) && typeof finding[field] !== "string") {
      issues.push(`${path}: ${field} must be a string`);
    }
  }
  if (!nonEmptyText(finding.title)) {
    issues.push(`${path}: title must be non-empty`);
  }
  if (!CLASSIFICATIONS.has(finding.classification)) {
    issues.push(`${path}: classification is not allowed`);
  }
  if (!SEVERITIES.has(finding.severity)) {
    issues.push(`${path}: severity is not allowed`);
  }
  if (!STATUSES.has(finding.status)) {
    issues.push(`${path}: status is not allowed`);
  }
  if (!nonEmptyText(finding.recovery_complexity)) {
    issues.push(`${path}: recovery_complexity must be non-empty`);
  }
  if (finding.cvss_version !== "4.0") {
    issues.push(`${path}: cvss_version must be 4.0`);
  }
  if (nonEmptyText(finding.verified_at) && !isIsoTimestamp(finding.verified_at)) {
    issues.push(`${path}: verified_at must be an ISO 8601 timestamp with a timezone`);
  }
  if (
    Object.hasOwn(finding, "cvss_not_applicable_reason") &&
    !nonEmptyText(finding.cvss_not_applicable_reason)
  ) {
    issues.push(`${path}: cvss_not_applicable_reason must be non-empty text when present`);
  }
}

function validateArrayFields(finding, path, issues) {
  for (const field of ARRAY_FIELDS) {
    if (OPTIONAL_ARRAY_FIELDS.has(field) && !Object.hasOwn(finding, field)) {
      continue;
    }
    const value = finding[field];
    if (!Array.isArray(value)) {
      issues.push(`${path}: ${field} must be an array`);
      continue;
    }
    if (value.length > 256) {
      issues.push(`${path}: ${field} exceeds 256 entries`);
    }
    const seen = new Set();
    value.forEach((item, index) => {
      if (!nonEmptyText(item)) {
        issues.push(`${path}: ${field}[${index}] must be non-empty text`);
        return;
      }
      if (item.length > (COMMAND_FIELDS.has(field) ? 4096 : 16384)) {
        issues.push(`${path}: ${field}[${index}] exceeds its sanitized-evidence limit`);
      }
      if (seen.has(item)) {
        issues.push(`${path}: ${field} contains a duplicate entry`);
      }
      seen.add(item);
    });
  }

  if (!Array.isArray(finding.deployment_assumptions) || finding.deployment_assumptions.length === 0) {
    issues.push(`${path}: deployment_assumptions must contain at least one honest deployment assumption`);
  }

  for (const [index, affectedPath] of arrayValue(finding.affected_paths).entries()) {
    if (/^(?:\/|~|[A-Za-z]:[\\/])/.test(affectedPath) || /(^|[\\/])\.\.([\\/]|$)/.test(affectedPath)) {
      issues.push(`${path}: affected_paths[${index}] must be repository-relative and traversal-free`);
    }
  }

  for (const [index, requirementId] of arrayValue(finding.owasp_asvs).entries()) {
    if (!/^OWASP ASVS 5\.0\.0 V\d+\.\d+\.\d+$/.test(requirementId)) {
      issues.push(`${path}: owasp_asvs[${index}] must be an exact OWASP ASVS 5.0.0 requirement ID`);
    }
  }
  for (const [index, testId] of arrayValue(finding.wstg).entries()) {
    if (!/^WSTG-v42-[A-Z]+-\d{2}$/.test(testId)) {
      issues.push(`${path}: wstg[${index}] must be an exact WSTG v4.2 test ID`);
    }
  }
  for (const [index, techniqueId] of arrayValue(finding.mitre_attack).entries()) {
    if (!/^T\d{4}(?:\.\d{3})?$/.test(techniqueId)) {
      issues.push(`${path}: mitre_attack[${index}] must use MITRE ATT&CK technique or sub-technique ID syntax`);
    }
  }
}

function validateCvss(finding, path, issues) {
  const score = finding.cvss_score;
  if (score !== null && (typeof score !== "number" || !Number.isFinite(score) || score < 0 || score > 10)) {
    issues.push(`${path}: cvss_score must be null or a number from 0 through 10`);
  }
  if (typeof score === "number" && Math.abs(score * 10 - Math.round(score * 10)) > Number.EPSILON) {
    issues.push(`${path}: cvss_score must use at most one decimal place`);
  }

  const vector = finding.cvss_vector;
  if (typeof vector !== "string") {
    return;
  }
  if (vector.length === 0) {
    if (score !== null) {
      issues.push(`${path}: cvss_score must be null when cvss_vector is empty`);
    }
  } else {
    validateCvssVector(vector, path, issues);
    if (score === null) {
      issues.push(`${path}: cvss_score is required when cvss_vector is present`);
    }
  }

  if (
    CVSS_REQUIRED_CLASSIFICATIONS.has(finding.classification) &&
    CONFIRMED_OR_LATER.has(finding.status) &&
    finding.severity !== "INFORMATIONAL" &&
    vector.length === 0
  ) {
    issues.push(`${path}: confirmed technical finding requires a CVSS v4.0 vector and score`);
  }
  if (
    CVSS_OPTIONAL_WITH_RATIONALE_CLASSIFICATIONS.has(finding.classification) &&
    CONFIRMED_OR_LATER.has(finding.status) &&
    finding.severity !== "INFORMATIONAL" &&
    vector.length === 0 &&
    !nonEmptyText(finding.cvss_not_applicable_reason)
  ) {
    issues.push(`${path}: confirmed reliability or availability finding without CVSS requires cvss_not_applicable_reason`);
  }
}

function validateCvssVector(vector, path, issues) {
  if (!vector.startsWith("CVSS:4.0/")) {
    issues.push(`${path}: cvss_vector must start with CVSS:4.0/`);
    return;
  }
  const metrics = new Map();
  const segments = vector.slice("CVSS:4.0/".length).split("/");
  for (const segment of segments) {
    const match = /^([A-Z]{1,3}):([A-Z0-9]+)$/.exec(segment);
    if (!match) {
      issues.push(`${path}: cvss_vector contains a malformed metric`);
      return;
    }
    const [, metric, value] = match;
    if (metrics.has(metric)) {
      issues.push(`${path}: cvss_vector contains a duplicate metric`);
      return;
    }
    metrics.set(metric, value);
  }
  for (const [metric, allowedValues] of CVSS_BASE_VALUES) {
    if (!metrics.has(metric)) {
      issues.push(`${path}: cvss_vector lacks required base metric ${metric}`);
    } else if (!allowedValues.has(metrics.get(metric))) {
      issues.push(`${path}: cvss_vector has an invalid ${metric} value`);
    }
  }
}

function validateLifecycle(finding, path, commitExists, validationTime, issues) {
  validateLifecycleHistory(finding, path, issues);
  if (!STATUSES.has(finding.status)) {
    return;
  }

  if (["REPRODUCING", "REOPENED"].includes(finding.status) || CONFIRMED_OR_LATER.has(finding.status) || ["FALSE_POSITIVE", "NOT_APPLICABLE"].includes(finding.status)) {
    requireText(finding, "reproduction_environment", path, issues);
    requireArray(finding, "reproduction_commands", path, issues);
    requireText(finding, "expected_secure_result", path, issues);
  }

  if (CONFIRMED_OR_LATER.has(finding.status)) {
    for (const field of [
      "business_impact",
      "trust_boundary",
      "observed_result",
      "exploitability",
      "blast_radius",
      "detection_result",
      "root_cause",
    ]) {
      requireText(finding, field, path, issues);
    }
    for (const field of ["affected_assets", "affected_components", "attack_preconditions", "affected_paths", "tests_required"]) {
      requireArray(finding, field, path, issues);
    }
  }

  if (["FALSE_POSITIVE", "NOT_APPLICABLE"].includes(finding.status)) {
    requireText(finding, "observed_result", path, issues);
    requireText(finding, "root_cause", path, issues);
  }
  if (finding.status === "FALSE_POSITIVE" && finding.classification !== "FALSE_POSITIVE") {
    issues.push(`${path}: FALSE_POSITIVE status requires FALSE_POSITIVE classification`);
  }
  if (finding.status === "NOT_APPLICABLE" && finding.classification !== "NOT_APPLICABLE") {
    issues.push(`${path}: NOT_APPLICABLE status requires NOT_APPLICABLE classification`);
  }
  const historyReachedConfirmedState = Array.isArray(finding.lifecycle_history) &&
    finding.lifecycle_history.some((entry) => CONFIRMED_OR_LATER.has(entry?.status));
  if (
    finding.classification === "UNPROVEN_SECURITY_CLAIM" &&
    (CONFIRMED_OR_LATER.has(finding.status) || historyReachedConfirmedState)
  ) {
    issues.push(`${path}: UNPROVEN_SECURITY_CLAIM cannot occupy a confirmed-or-later lifecycle state`);
  }
  if (
    CONFIRMED_OR_LATER.has(finding.status) &&
    ["FALSE_POSITIVE", "NOT_APPLICABLE"].includes(finding.classification)
  ) {
    issues.push(`${path}: ${finding.status} status requires an evidence-backed classification`);
  }

  if (["FIX_PLANNED", "FIXING"].includes(finding.status) || FIXED_OR_LATER.has(finding.status)) {
    requireText(finding, "proposed_fix", path, issues);
    requireArray(finding, "tests_required", path, issues);
  }
  if (FIXED_OR_LATER.has(finding.status)) {
    requireArray(finding, "fix_commits", path, issues);
    requireArray(finding, "regression_results", path, issues);
    const affectedPaths = arrayValue(finding.affected_paths);
    if (affectedPaths.length > 0 && !affectedPaths.some(isImplementationOrTestPath)) {
      const targetKind = affectedPaths.some(isDocumentationPath)
        ? "target documentation cannot serve as implementation proof"
        : "an implementation or test path is required as implementation proof";
      issues.push(`${path}: ${finding.status} status ${targetKind}`);
    }
    if (!hasNegativeRegressionEvidence([
      ...arrayValue(finding.tests_required),
      ...arrayValue(finding.retest_commands),
    ])) {
      issues.push(`${path}: ${finding.status} status requires an explicit negative regression reference`);
    }
    if (!hasNegativeRegressionResult(finding.regression_results)) {
      issues.push(`${path}: ${finding.status} status requires an explicit executed negative regression result`);
    }
    validateExecutedResults(finding.regression_results, "regression_results", path, issues);
  }
  for (const [index, commit] of arrayValue(finding.fix_commits).entries()) {
    if (!COMMIT_PATTERN.test(commit)) {
      issues.push(`${path}: fix_commits[${index}] must be a 7-to-40 character Git commit ID`);
    } else if (!commitExists(commit)) {
      issues.push(`${path}: fix_commits[${index}] does not identify an existing commit`);
    }
  }

  if (INDEPENDENT_RETEST_STATUSES.has(finding.status)) {
    requireArray(finding, "retest_commands", path, issues);
    if (!isIndependentRetestRole(finding.verified_by_role)) {
      issues.push(`${path}: independent retest status requires an independent retest reviewer role`);
    }
  }
  if (["RETEST_FAILED", "RETEST_PASSED", "CLOSED"].includes(finding.status)) {
    requireArray(finding, "retest_results", path, issues);
    validateExecutedResults(finding.retest_results, "retest_results", path, issues);
  }
  if (["RETEST_PASSED", "CLOSED"].includes(finding.status)) {
    requireArray(finding, "regression_results", path, issues);
    validateExecutedResults(finding.regression_results, "regression_results", path, issues);
  }

  if (finding.status === "BLOCKED_EXTERNAL") {
    requireArray(finding, "external_blockers", path, issues);
  }
  if (["ACCEPTED_RISK", "CLOSED"].includes(finding.status)) {
    requireText(finding, "residual_risk", path, issues);
  }
  validateRiskAcceptance(finding, path, validationTime, issues);
  if (CONCLUSION_STATUSES.has(finding.status)) {
    requireText(finding, "verified_at", path, issues);
    requireText(finding, "verified_by_role", path, issues);
  }

  if (finding.status === "CLOSED") {
    const allAttackCommands = [
      ...arrayValue(finding.reproduction_commands),
      ...arrayValue(finding.retest_commands),
    ];
    if (allAttackCommands.length > 0 && allAttackCommands.every((command) => SCANNER_COMMAND_PATTERN.test(command))) {
      issues.push(`${path}: CLOSED finding cannot rely on scanner commands alone`);
    }
  }
}

function validateEvidenceClaims(finding, path, issues) {
  const fixtureBacked = [
    finding.reproduction_environment,
    ...arrayValue(finding.affected_components),
    ...arrayValue(finding.deployment_assumptions),
    ...arrayValue(finding.reproduction_commands),
  ].some(containsFixtureMarker);
  const resultFields = [
    ["observed_result", [finding.observed_result]],
    ["detection_result", [finding.detection_result]],
    ["retest_results", arrayValue(finding.retest_results)],
    ["regression_results", arrayValue(finding.regression_results)],
  ];
  for (const [field, values] of resultFields) {
    values.forEach((value, index) => {
      const fieldPath = values.length > 1 ? `${field}[${index}]` : field;
      if (containsUnavailablePassClaim(value)) {
        issues.push(`${path}: ${fieldPath} represents unavailable tooling as passed`);
      }
      if (
        containsFixtureRuntimeOrLiveClaim(value) ||
        (fixtureBacked && containsRuntimeOrLiveClaim(value))
      ) {
        issues.push(`${path}: ${fieldPath} represents mock or fixture evidence as runtime, live, production, or QA_FULL evidence`);
      }
    });
  }
}

function validateRiskAcceptance(finding, path, validationTime, issues) {
  const acceptance = finding.risk_acceptance;
  if (finding.status !== "ACCEPTED_RISK" && acceptance === undefined) {
    return;
  }
  if (!isPlainObject(acceptance)) {
    issues.push(`${path}: ${finding.status} status requires a risk_acceptance object`);
    return;
  }

  const allowedFields = new Set([
    "authorized_by",
    "authorized_role",
    "rationale",
    "compensating_controls",
    "review_at",
  ]);
  for (const field of Object.keys(acceptance)) {
    if (!allowedFields.has(field)) {
      issues.push(`${path}: risk_acceptance contains unsupported field ${field}`);
    }
  }
  for (const field of ["authorized_by", "authorized_role", "rationale"]) {
    if (!nonEmptyText(acceptance[field])) {
      issues.push(`${path}: ACCEPTED_RISK requires non-empty risk_acceptance.${field}`);
    }
  }
  if (!Array.isArray(acceptance.compensating_controls) || acceptance.compensating_controls.length === 0) {
    issues.push(`${path}: ACCEPTED_RISK requires non-empty risk_acceptance.compensating_controls`);
  } else {
    if (acceptance.compensating_controls.length > 256) {
      issues.push(`${path}: risk_acceptance.compensating_controls exceeds 256 entries`);
    }
    const seen = new Set();
    acceptance.compensating_controls.forEach((control, index) => {
      if (!nonEmptyText(control)) {
        issues.push(`${path}: risk_acceptance.compensating_controls[${index}] must be non-empty text`);
      } else if (control.length > 16384) {
        issues.push(`${path}: risk_acceptance.compensating_controls[${index}] exceeds its sanitized-evidence limit`);
      } else if (seen.has(control)) {
        issues.push(`${path}: risk_acceptance.compensating_controls contains a duplicate entry`);
      }
      seen.add(control);
    });
  }

  if (!isIsoTimestamp(acceptance.review_at)) {
    issues.push(`${path}: ACCEPTED_RISK requires risk_acceptance.review_at as an ISO 8601 timestamp with a timezone`);
    return;
  }
  const reviewTime = Date.parse(acceptance.review_at);
  if (isIsoTimestamp(finding.verified_at) && reviewTime <= Date.parse(finding.verified_at)) {
    issues.push(`${path}: risk_acceptance.review_at must be later than verified_at`);
  }
  if (Number.isFinite(validationTime) && reviewTime <= validationTime) {
    issues.push(`${path}: risk acceptance is expired and requires authorized review`);
  }
}

function validateLifecycleHistory(finding, path, issues) {
  const history = finding.lifecycle_history;
  if (!Array.isArray(history) || history.length === 0) {
    issues.push(`${path}: lifecycle_history must be a non-empty array`);
    return;
  }
  if (history.length > 256) {
    issues.push(`${path}: lifecycle_history exceeds 256 entries`);
  }
  let previous;
  let previousTime;
  history.forEach((entry, index) => {
    if (!isPlainObject(entry)) {
      issues.push(`${path}: lifecycle_history[${index}] must be an object`);
      return;
    }
    const allowedFields = new Set(["status", "changed_at", "changed_by_role", "rationale"]);
    for (const field of allowedFields) {
      if (!nonEmptyText(entry[field])) {
        issues.push(`${path}: lifecycle_history[${index}].${field} must be non-empty text`);
      }
    }
    for (const field of Object.keys(entry)) {
      if (!allowedFields.has(field)) {
        issues.push(`${path}: lifecycle_history[${index}] contains an unsupported field`);
      }
    }
    if (!STATUSES.has(entry.status)) {
      issues.push(`${path}: lifecycle_history[${index}].status is not allowed`);
      return;
    }
    if (!isIsoTimestamp(entry.changed_at)) {
      issues.push(`${path}: lifecycle_history[${index}].changed_at must be an ISO 8601 timestamp with a timezone`);
    } else {
      const time = Date.parse(entry.changed_at);
      if (previousTime !== undefined && time <= previousTime) {
        issues.push(`${path}: lifecycle_history timestamps must be strictly chronological`);
      }
      previousTime = time;
    }
    if (index === 0 && entry.status !== "SUSPECTED") {
      issues.push(`${path}: lifecycle_history must begin at SUSPECTED`);
    }
    if (previous && !ALLOWED_TRANSITIONS.get(previous)?.has(entry.status)) {
      issues.push(`${path}: lifecycle_history contains a disallowed status transition`);
    }
    previous = entry.status;
  });

  if (history.length > 0 && history.at(-1)?.status !== finding.status) {
    issues.push(`${path}: lifecycle_history must end at the current status`);
  }
  const lastEntry = history.at(-1);
  if (
    isIsoTimestamp(finding.verified_at) &&
    isPlainObject(lastEntry) &&
    isIsoTimestamp(lastEntry.changed_at) &&
    Date.parse(finding.verified_at) < Date.parse(lastEntry.changed_at)
  ) {
    issues.push(`${path}: verified_at cannot precede the current lifecycle transition timestamp`);
  }

  const lastReopenedIndex = history.findLastIndex((entry) => entry?.status === "REOPENED");
  const activeHistory = history.slice(lastReopenedIndex + 1);
  const prerequisites = LIFECYCLE_PREREQUISITES.get(finding.status);
  const missingPrerequisites = findMissingLifecycleStatuses(activeHistory, prerequisites);
  for (const missingPrerequisite of missingPrerequisites) {
    issues.push(`${path}: ${finding.status} lifecycle_history lacks ${missingPrerequisite} ordered prerequisite in the active lifecycle`);
  }
  if (
    Array.isArray(prerequisites) &&
    prerequisites.length > 0 &&
    missingPrerequisites.length === 0 &&
    !containsOrderedLifecycleStatuses(activeHistory, prerequisites)
  ) {
    issues.push(`${path}: ${finding.status} lifecycle_history remediation prerequisites are out of order in the active lifecycle`);
  }

  for (const entry of history.filter((item) =>
    ["INDEPENDENT_RETEST", "RETEST_PASSED"].includes(item?.status))) {
    if (!isIndependentRetestRole(entry.changed_by_role)) {
      issues.push(`${path}: ${entry.status} lifecycle transition requires an independent retest reviewer role`);
    }
  }
}

function findMissingLifecycleStatuses(history, requiredStatuses) {
  if (!Array.isArray(requiredStatuses) || requiredStatuses.length === 0) {
    return [];
  }
  const presentStatuses = new Set(history.map((entry) => entry?.status));
  return requiredStatuses.filter((status) => !presentStatuses.has(status));
}

function containsOrderedLifecycleStatuses(history, requiredStatuses) {
  let requiredIndex = 0;
  for (const entry of history) {
    if (entry?.status === requiredStatuses[requiredIndex]) {
      requiredIndex += 1;
    }
  }
  return requiredIndex === requiredStatuses.length;
}

function validateExecutedResults(value, field, path, issues) {
  const results = arrayValue(value);
  const executed = results.some((result) => !/^(?:NOT[_ ]?RUN|SKIPPED|PENDING|TOOLING_UNAVAILABLE|UNKNOWN)\b/i.test(result.trim()));
  if (!executed) {
    issues.push(`${path}: ${field} lacks an executed result`);
  }
  if (results.some((result) => containsUnavailablePassClaim(result))) {
    issues.push(`${path}: ${field} records unavailable tooling as passed`);
  }
}

function validateSanitization(finding, path, issues) {
  walkStrings(finding, (value, fieldPath) => {
    if (HIGH_CONFIDENCE_SECRET_PATTERNS.some((pattern) => pattern.test(value))) {
      issues.push(`${path}: ${fieldPath} contains unredacted secret-like material`);
      return;
    }
    if (containsUnsafeCredentialHeader(value, AUTHORIZATION_PATTERN) || containsUnsafeCredentialHeader(value, COOKIE_PATTERN)) {
      issues.push(`${path}: ${fieldPath} contains an unredacted credential header`);
      return;
    }
    const commandField = /^finding\.(?:reproduction_commands|retest_commands)\[\d+\]$/.test(fieldPath);
    if (containsUnsafeSensitiveAssignment(value, { allowLocalCsprng: commandField })) {
      issues.push(`${path}: ${fieldPath} contains an unredacted sensitive assignment`);
    }
  });

  for (const field of COMMAND_FIELDS) {
    for (const [index, command] of arrayValue(finding[field]).entries()) {
      if (/[\r\n\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(command)) {
        issues.push(`${path}: ${field}[${index}] must be one sanitized command line`);
      }
      if (/\bdocker\s+(?:system|volume)\s+prune\b/i.test(command)) {
        issues.push(`${path}: ${field}[${index}] contains a forbidden broad Docker cleanup command`);
      }
      if (/\brm\s+-[A-Za-z]*r[A-Za-z]*f[A-Za-z]*\s+(?:\/|~|\$\{?HOME\}?)(?:\s|$)/i.test(command)) {
        issues.push(`${path}: ${field}[${index}] contains a forbidden broad filesystem command`);
      }
    }
  }
}

function containsUnsafeCredentialHeader(value, pattern) {
  for (const match of value.matchAll(pattern)) {
    if (!isSanitizedPlaceholder(match[1])) {
      return true;
    }
  }
  return false;
}

function containsUnsafeSensitiveAssignment(value, { allowLocalCsprng = false } = {}) {
  for (const match of value.matchAll(SENSITIVE_ASSIGNMENT_PATTERN)) {
    const variable = match[1];
    if (/(?:_FILE|_PATH|_REF|_REFERENCE)$/i.test(variable)) {
      continue;
    }
    const assigned = match[2] ?? match[3] ?? match[4] ?? "";
    if (allowLocalCsprng && commandExposesGeneratedAssignment(value, variable, match.index ?? 0)) {
      return true;
    }
    if (!isSanitizedPlaceholder(assigned)) {
      if (
        allowLocalCsprng &&
        isExactLocalCsprngSubstitution(assigned)
      ) {
        continue;
      }
      return true;
    }
  }
  return false;
}

function isExactLocalCsprngSubstitution(value) {
  return /^\$\(openssl rand -hex 32\)$/.test(value);
}

function commandExposesGeneratedAssignment(command, variable, assignmentIndex) {
  if (/(?:^|[;&|]\s*)set\s+-x\b|(?:^|[;&|]\s*)(?:bash|sh)\s+-x\b/i.test(command)) {
    return true;
  }

  const segmentPrefix = command
    .slice(0, assignmentIndex)
    .split(/&&|\|\||[;|\n]/)
    .at(-1) ?? "";
  if (/^\s*(?:echo|printf)\b/i.test(segmentPrefix)) {
    return true;
  }

  const escapedVariable = variable.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const outputAfterAssignment = new RegExp(
    `(?:^|&&|\\|\\||[;|\\n])\\s*(?:echo|printf)\\b[^;&|\\n]*(?:\\$\\{?${escapedVariable}\\}?|\\$\\(openssl rand -hex 32\\))`,
    "i",
  );
  return outputAfterAssignment.test(command.slice(assignmentIndex));
}

function isSanitizedPlaceholder(value) {
  const normalized = String(value).trim().replace(/["',;}]+$/g, "");
  return /^(?:<[^>]*(?:redacted|synthetic|fixture|path|file|reference|value)[^>]*>|\[REDACTED\]|REDACTED|\*{3,}|\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*)$/i.test(normalized);
}

function walkStrings(value, visitor, fieldPath = "finding") {
  if (typeof value === "string") {
    visitor(value, fieldPath);
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => walkStrings(item, visitor, `${fieldPath}[${index}]`));
    return;
  }
  if (isPlainObject(value)) {
    for (const [key, nested] of Object.entries(value)) {
      walkStrings(nested, visitor, `${fieldPath}.${key}`);
    }
  }
}

function requireText(finding, field, path, issues) {
  if (!nonEmptyText(finding[field])) {
    issues.push(`${path}: ${finding.status} status requires non-empty ${field}`);
  }
}

function requireArray(finding, field, path, issues) {
  if (!Array.isArray(finding[field]) || finding[field].length === 0) {
    issues.push(`${path}: ${finding.status} status requires non-empty ${field}`);
  }
}

function nonEmptyText(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function arrayValue(value) {
  return Array.isArray(value) ? value.filter((item) => typeof item === "string") : [];
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isIsoTimestamp(value) {
  return typeof value === "string" &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(value) &&
    Number.isFinite(Date.parse(value));
}

function isIndependentRetestRole(value) {
  return nonEmptyText(value) && /(?:independent.*(?:retest|review)|retest.*review)/i.test(value);
}

function normalizeValidationTime(value) {
  if (value instanceof Date) {
    return value.getTime();
  }
  if (typeof value === "number") {
    return value;
  }
  if (typeof value === "string") {
    return Date.parse(value);
  }
  return Number.NaN;
}

function resultFor(findings, issues, summaries = []) {
  const uniqueIssues = [...new Set(issues)];
  return {
    ok: uniqueIssues.length === 0,
    findings,
    directory: EVIDENCE_DIRECTORY,
    schema: "schemas/security-finding-evidence.schema.json",
    summaries,
    issues: uniqueIssues,
  };
}

function repositoryCommitExists(commit) {
  try {
    execFileSync("git", ["cat-file", "-e", `${commit}^{commit}`], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function isMainModule() {
  return process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
}

if (isMainModule()) {
  const result = validateSecurityFindingEvidence();
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  process.exitCode = result.ok ? 0 : 1;
}
