#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { basename, join, resolve } from "node:path";

export const FINDING_GROUPS = Object.freeze({
  security: Object.freeze([
    "SEC-001",
    "SEC-002",
    "SEC-003",
    "SEC-004",
    "SEC-005",
    "SEC-006",
    "SEC-007",
    "SEC-008",
    "SEC-009",
    "SEC-010",
  ]),
  reliability: Object.freeze([
    "REL-001",
    "REL-002",
    "REL-003",
    "REL-004",
    "REL-005",
    "REL-006",
    "REL-007",
  ]),
  performance: Object.freeze(["PERF-001", "PERF-002", "PERF-003"]),
});

const REQUIRED_FIELDS = Object.freeze([
  "finding_id",
  "classification",
  "severity",
  "original_reproduction",
  "original_result",
  "root_cause",
  "files_changed",
  "tests_added",
  "verification_commands",
  "verification_results",
  "benchmark_before",
  "benchmark_after",
  "security_regression",
  "failure_regression",
  "performance_regression",
  "known_limitations",
  "external_blockers",
  "commit_shas",
  "verified_at",
  "status",
]);

const CLOSED_STATUSES = new Set(["CLOSED", "ACCEPTED_WITH_EVIDENCE"]);
const ALLOWED_STATUSES = new Set([...CLOSED_STATUSES, "OPEN", "BLOCKED_EXTERNAL"]);
const ARRAY_FIELDS = new Set([
  "files_changed",
  "tests_added",
  "verification_commands",
  "verification_results",
  "known_limitations",
  "external_blockers",
  "commit_shas",
]);

export function validateFindingEvidence({
  root = process.cwd(),
  commitExists = repositoryCommitExists,
} = {}) {
  const issues = [];
  const evidence = [];

  for (const [group, expectedIds] of Object.entries(FINDING_GROUPS)) {
    const directory = resolve(root, "evidence", group);
    if (!existsSync(directory)) {
      issues.push(`missing finding evidence directory evidence/${group}`);
      continue;
    }
    const files = new Set(readdirSync(directory).filter((file) => file.endsWith(".json")));
    for (const findingId of expectedIds) {
      const fileName = `${findingId}.json`;
      const relativePath = `evidence/${group}/${fileName}`;
      if (!files.has(fileName)) {
        issues.push(`missing required finding evidence ${relativePath}`);
        continue;
      }
      const path = join(directory, fileName);
      let finding;
      try {
        finding = JSON.parse(readFileSync(path, "utf8"));
      } catch {
        issues.push(`${relativePath}: invalid JSON`);
        continue;
      }
      evidence.push({ group, path: relativePath, finding });
      validateFinding({ group, path: relativePath, findingId, finding, commitExists, issues });
    }
  }

  return {
    ok: issues.length === 0,
    findings: evidence.length,
    expected_findings: Object.values(FINDING_GROUPS).flat().length,
    issues,
  };
}

function validateFinding({ group, path, findingId, finding, commitExists, issues }) {
  for (const field of REQUIRED_FIELDS) {
    if (!(field in finding)) {
      issues.push(`${path}: missing required field ${field}`);
    }
  }
  if (finding.finding_id !== findingId || basename(path, ".json") !== findingId) {
    issues.push(`${path}: finding_id must match file name ${findingId}`);
  }
  if (!ALLOWED_STATUSES.has(finding.status)) {
    issues.push(`${path}: unsupported status ${finding.status}`);
  }
  for (const field of ARRAY_FIELDS) {
    if (!Array.isArray(finding[field])) {
      issues.push(`${path}: ${field} must be an array`);
    }
  }

  if (!CLOSED_STATUSES.has(finding.status)) {
    return;
  }

  for (const field of ["original_reproduction", "original_result", "root_cause", "verified_at"]) {
    if (!nonEmptyText(finding[field])) {
      issues.push(`${path}: closed finding lacks ${field}`);
    }
  }
  for (const field of ["files_changed", "tests_added", "verification_commands", "verification_results", "commit_shas"]) {
    if (!Array.isArray(finding[field]) || finding[field].length === 0) {
      issues.push(`${path}: closed finding lacks ${field}`);
    }
  }
  if ((finding.verification_results ?? []).some((result) => /mandatory.*skip|skip.*mandatory/i.test(String(result)))) {
    issues.push(`${path}: skipped mandatory verification cannot close a finding`);
  }
  for (const commit of finding.commit_shas ?? []) {
    if (!commitExists(commit)) {
      issues.push(`${path}: commit ${commit} does not exist`);
    }
  }
  if (finding.evidence_scope === "FIXTURE" && finding.contains_production_evidence === true) {
    issues.push(`${path}: fixture evidence cannot be called production evidence`);
  }
  if (finding.contains_human_signoff === true) {
    issues.push(`${path}: automated finding evidence cannot invent human signoff`);
  }

  if (group === "security" && !passedRegression(finding.security_regression)) {
    issues.push(`${path}: closed security finding lacks passing negative security regression`);
  }
  if (group === "reliability" && !passedRegression(finding.failure_regression)) {
    issues.push(`${path}: closed reliability finding lacks passing failure regression`);
  }
  if (group === "performance") {
    if (!nonEmptyObject(finding.benchmark_before) || !nonEmptyObject(finding.benchmark_after)) {
      issues.push(`${path}: closed performance finding requires before and after benchmark results`);
    }
    if (!passedRegression(finding.performance_regression)) {
      issues.push(`${path}: closed performance finding lacks passing performance regression`);
    }
    validatePerformanceErrors(path, finding, issues);
  }
}

function validatePerformanceErrors(path, finding, issues) {
  const maximumErrors = Number(finding.accepted_thresholds?.max_errors ?? 0);
  for (const [workload, result] of Object.entries(finding.benchmark_after ?? {})) {
    const errors = Number(result?.errors);
    if (!Number.isFinite(errors)) {
      issues.push(`${path}: benchmark_after.${workload} lacks numeric errors`);
    } else if (errors > maximumErrors) {
      issues.push(`${path}: benchmark_after.${workload} errors ${errors} exceed accepted ${maximumErrors}`);
    }
  }
}

function nonEmptyText(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function nonEmptyObject(value) {
  return value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).length > 0;
}

function passedRegression(value) {
  return nonEmptyText(value) && !/^(NOT_RUN|SKIPPED|PENDING|FAILED)$/i.test(value.trim());
}

function repositoryCommitExists(commit) {
  try {
    execFileSync("git", ["cat-file", "-e", `${commit}^{commit}`], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const result = validateFindingEvidence();
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  process.exitCode = result.ok ? 0 : 1;
}
