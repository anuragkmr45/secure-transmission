#!/usr/bin/env node
import { existsSync, lstatSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

import {
  containsFixtureRuntimeOrLiveClaim,
  containsFixtureMarker,
  containsUnavailablePassClaim,
} from "./security-semantics.mjs";

const BASELINE_PATH = "evidence/security/baseline/SEC-M1-BASELINE.json";
const RUNTIME_PATH = "evidence/security/baseline/SEC-M1-CONTAINER-RUNTIME.json";
const SCANNER_SUMMARY_PATH = "evidence/security/scanners/SEC-M1-SCANNER-SUMMARY.json";
const MAX_EVIDENCE_BYTES = 2 * 1024 * 1024;
const UNAVAILABLE_STATUS = /^(?:TOOLING_UNAVAILABLE|UNAVAILABLE|NOT_INSTALLED|COMMAND_NOT_FOUND|MISSING)$/i;
const DIRECT_PASS_RESULT = /^(?:PASS|PASSED)$/i;
const NEGATED_FIXTURE_MARKER = /(?:\b(?:no|not|never|without)\b.{0,20}\b(?:fixture|mock)\b|\b(?:fixture|mock)\b(?:\s+(?:evidence|service))?\s+(?:is|was|=|:)\s*(?:absent|false|none|not (?:present|used))\b)/i;

export function validateSecurityBaselineEvidence({
  root = process.cwd(),
  requireEvidence = true,
} = {}) {
  const issues = [];
  const baseline = readEvidenceJson(root, BASELINE_PATH, requireEvidence, issues);
  const runtime = readEvidenceJson(root, RUNTIME_PATH, requireEvidence, issues);
  const scannerSummary = readEvidenceJson(root, SCANNER_SUMMARY_PATH, requireEvidence, issues);

  if (baseline) {
    validateScannerClaims(baseline, issues);
    validateFixtureClaims(baseline, BASELINE_PATH, issues);
    if (baseline.scanner_evidence !== SCANNER_SUMMARY_PATH) {
      issues.push(`${BASELINE_PATH}: scanner_evidence must reference ${SCANNER_SUMMARY_PATH}`);
    }
  }
  if (runtime) {
    validateFixtureClaims(runtime, RUNTIME_PATH, issues);
  }
  if (baseline && runtime && containsFixtureName(runtime)) {
    if (baseline.security_assertions?.no_live_hexdns_evidence !== true) {
      issues.push(`${BASELINE_PATH}: fixture-backed runtime requires no_live_hexdns_evidence=true`);
    }
    if (containsFixtureRuntimeOrLiveClaim(`fixture ${String(runtime.classification ?? "")}`)) {
      issues.push(`${RUNTIME_PATH}: fixture-backed runtime cannot use a runtime-verified, live, production, or QA_FULL classification`);
    }
  }
  if (scannerSummary) {
    validateScannerSummary(scannerSummary, root, issues);
    validateFixtureClaims(scannerSummary, SCANNER_SUMMARY_PATH, issues);
  }

  return {
    ok: issues.length === 0,
    files: [
      baseline && BASELINE_PATH,
      runtime && RUNTIME_PATH,
      scannerSummary && SCANNER_SUMMARY_PATH,
    ].filter(Boolean),
    issues: [...new Set(issues)],
  };
}

function validateScannerSummary(summary, root, issues) {
  const retention = isPlainObject(summary.retention) ? summary.retention : {};
  if (retention.raw_secret_candidate_output_retained !== false) {
    issues.push(`${SCANNER_SUMMARY_PATH}: raw secret candidate output must not be retained`);
  }
  if (retention.raw_scanner_output_retained !== false) {
    issues.push(`${SCANNER_SUMMARY_PATH}: raw scanner output must not be retained`);
  }
  if (retention.temporary_workspace_cleanup_required !== false) {
    issues.push(`${SCANNER_SUMMARY_PATH}: temporary scanner workspace cleanup must be complete`);
  }
  if (!String(retention.temporary_workspace_cleanup_result ?? "").startsWith("PASS:")) {
    issues.push(`${SCANNER_SUMMARY_PATH}: temporary scanner workspace cleanup result must be recorded`);
  }

  const assertions = isPlainObject(summary.security_assertions)
    ? summary.security_assertions
    : {};
  if (assertions.raw_secret_values_retained !== false) {
    issues.push(`${SCANNER_SUMMARY_PATH}: raw_secret_values_retained must be false`);
  }
  if (assertions.secret_candidates_verified_against_external_services !== false) {
    issues.push(
      `${SCANNER_SUMMARY_PATH}: secret candidates must not be verified against external services`,
    );
  }

  const runtimeResults = isPlainObject(summary.runtime_image_results)
    ? summary.runtime_image_results
    : {};
  const images = Array.isArray(runtimeResults.images) ? runtimeResults.images : [];
  if (images.length !== 10) {
    issues.push(`${SCANNER_SUMMARY_PATH}: expected ten exact runtime and smoke image results`);
  }
  const imageNames = images
    .filter(isPlainObject)
    .map((entry) => String(entry.image ?? ""));
  if (new Set(imageNames).size !== imageNames.length) {
    issues.push(`${SCANNER_SUMMARY_PATH}: runtime image results must be unique`);
  }
  images.forEach((entry, index) => {
    if (!isPlainObject(entry) || typeof entry.image !== "string" || entry.image.length === 0) {
      issues.push(`${SCANNER_SUMMARY_PATH}: runtime_image_results.images[${index}] lacks an image`);
    }
    if (!isPlainObject(entry?.trivy) || !isPlainObject(entry?.grype)) {
      issues.push(
        `${SCANNER_SUMMARY_PATH}: runtime_image_results.images[${index}] lacks both scanner summaries`,
      );
    }
    for (const scanner of ["trivy", "grype"]) {
      for (const field of ["total", "critical", "high"]) {
        if (!Number.isInteger(entry?.[scanner]?.[field]) || entry[scanner][field] < 0) {
          issues.push(
            `${SCANNER_SUMMARY_PATH}: runtime_image_results.images[${index}].${scanner}.${field} must be a non-negative integer`,
          );
        }
      }
      if (
        Number.isInteger(entry?.[scanner]?.total) &&
        Number.isInteger(entry?.[scanner]?.critical) &&
        Number.isInteger(entry?.[scanner]?.high) &&
        entry[scanner].critical + entry[scanner].high > entry[scanner].total
      ) {
        issues.push(
          `${SCANNER_SUMMARY_PATH}: runtime_image_results.images[${index}].${scanner} severities exceed total`,
        );
      }
    }
    if (!Number.isInteger(entry?.trivy_secret_candidates) || entry.trivy_secret_candidates < 0) {
      issues.push(
        `${SCANNER_SUMMARY_PATH}: runtime_image_results.images[${index}] has an invalid secret-candidate count`,
      );
    }
  });

  for (const field of ["trivy_sanitized_precursor_sha256", "grype_sanitized_precursor_sha256"]) {
    if (!/^[a-f0-9]{64}$/.test(String(runtimeResults[field] ?? ""))) {
      issues.push(`${SCANNER_SUMMARY_PATH}: runtime_image_results.${field} must be a SHA-256`);
    }
  }

  const mappedFindings = Array.isArray(summary.mapped_findings) ? summary.mapped_findings : [];
  if (new Set(mappedFindings).size !== mappedFindings.length) {
    issues.push(`${SCANNER_SUMMARY_PATH}: mapped_findings contains duplicates`);
  }
  mappedFindings.forEach((findingId, index) => {
    if (!/^HS-SEC-\d{4}$/.test(String(findingId))) {
      issues.push(`${SCANNER_SUMMARY_PATH}: mapped_findings[${index}] has an invalid finding ID`);
      return;
    }
    const findingPath = `evidence/security/findings/${findingId}.json`;
    if (!existsSync(resolve(root, findingPath))) {
      issues.push(`${SCANNER_SUMMARY_PATH}: mapped finding does not exist: ${findingPath}`);
    }
  });
}

function readEvidenceJson(root, relativePath, required, issues) {
  const path = resolve(root, relativePath);
  if (!existsSync(path)) {
    if (required) {
      issues.push(`missing security baseline evidence ${relativePath}`);
    }
    return null;
  }
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.isSymbolicLink()) {
    issues.push(`${relativePath}: baseline evidence must be a regular file, not a link`);
    return null;
  }
  if (stat.size > MAX_EVIDENCE_BYTES) {
    issues.push(`${relativePath}: baseline evidence exceeds 2 MiB`);
    return null;
  }
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8"));
    if (!isPlainObject(parsed)) {
      issues.push(`${relativePath}: baseline evidence must be a JSON object`);
      return null;
    }
    return parsed;
  } catch {
    issues.push(`${relativePath}: invalid JSON`);
    return null;
  }
}

function validateScannerClaims(baseline, issues) {
  const scanners = isPlainObject(baseline.scanners) ? baseline.scanners : {};
  const commands = Array.isArray(baseline.executed_commands) ? baseline.executed_commands : [];
  for (const [scannerName, scanner] of Object.entries(scanners)) {
    if (!isPlainObject(scanner)) {
      issues.push(`${BASELINE_PATH}: scanners.${scannerName} must be an object`);
      continue;
    }
    const status = String(scanner.status ?? "");
    const unavailable = UNAVAILABLE_STATUS.test(status);
    if (containsUnavailablePassClaim(Object.values(scanner).join(" "))) {
      issues.push(`${BASELINE_PATH}: unavailable scanner ${scannerName} is represented as passed`);
    }
    if (!unavailable) {
      continue;
    }
    for (const command of commands.filter(isPlainObject)) {
      if (!commandMatchesScanner(command.command, scannerName)) {
        continue;
      }
      if (
        DIRECT_PASS_RESULT.test(String(command.result ?? "")) ||
        containsUnavailablePassClaim(Object.values(command).join(" "))
      ) {
        issues.push(`${BASELINE_PATH}: unavailable scanner ${scannerName} has a passing executed-command result`);
      }
    }
  }

  commands.filter(isPlainObject).forEach((command, index) => {
    if (containsUnavailablePassClaim(Object.values(command).join(" "))) {
      issues.push(`${BASELINE_PATH}: executed_commands[${index}] represents unavailable tooling as passed`);
    }
  });
}

function commandMatchesScanner(command, scannerName) {
  const normalizedCommand = String(command ?? "").toLowerCase().replace(/[^a-z0-9]/g, "");
  const normalizedScanner = String(scannerName).toLowerCase().replace(/[^a-z0-9]/g, "");
  return normalizedScanner.length > 0 && normalizedCommand.includes(normalizedScanner);
}

function validateFixtureClaims(value, path, issues) {
  walkStrings(value, (text, fieldPath) => {
    if (containsFixtureRuntimeOrLiveClaim(text)) {
      issues.push(`${path}: ${fieldPath} represents mock or fixture evidence as runtime, live, production, or QA_FULL evidence`);
    }
  });
}

function containsFixtureName(value) {
  let found = false;
  walkStrings(value, (text) => {
    if (
      containsFixtureMarker(text) &&
      !NEGATED_FIXTURE_MARKER.test(text)
    ) {
      found = true;
    }
  });
  return found;
}

function walkStrings(value, visitor, fieldPath = "evidence") {
  if (typeof value === "string") {
    visitor(value, fieldPath);
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => walkStrings(item, visitor, `${fieldPath}[${index}]`));
    return;
  }
  if (isPlainObject(value)) {
    Object.entries(value).forEach(([key, nested]) => walkStrings(nested, visitor, `${fieldPath}.${key}`));
  }
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isMainModule() {
  return process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
}

if (isMainModule()) {
  const result = validateSecurityBaselineEvidence();
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  process.exitCode = result.ok ? 0 : 1;
}
