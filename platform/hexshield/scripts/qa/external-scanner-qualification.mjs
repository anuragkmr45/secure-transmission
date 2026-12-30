#!/usr/bin/env node
import { accessSync, constants, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, delimiter, relative, resolve, sep } from "node:path";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";

import { redactObject, redactSensitive } from "../../internal/logging/redaction.js";

const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const evidencePath = process.env.HEXSHIELD_M4_EXTERNAL_SCANNER_EVIDENCE_PATH ?? null;
const releaseCandidatePath = process.env.HEXSHIELD_M4_RELEASE_EVIDENCE_PATH ?? "evidence/release/release-candidate.json";
const startedAt = new Date().toISOString();

const requiredTools = [
  {
    id: "trivy",
    command: "trivy",
    purpose: "filesystem and container image vulnerability plus secret scanning",
  },
  {
    id: "grype",
    command: "grype",
    purpose: "container image and SBOM vulnerability scanning",
  },
  {
    id: "osv_scanner",
    command: "osv-scanner",
    purpose: "open source dependency advisory scanning",
  },
  {
    id: "semgrep",
    command: "semgrep",
    purpose: "source static analysis",
  },
];

const optionalTools = [
  {
    id: "syft",
    command: "syft",
    purpose: "SBOM generation and image/package inventory",
  },
];

const tools = [...requiredTools, ...optionalTools].map(inspectTool);
const missingRequired = tools.filter((tool) => tool.required && tool.available !== true);
const packageJson = JSON.parse(readFileSync(resolve(repoRoot, "package.json"), "utf8"));
const releaseCandidateStatus = readRepoJson(releaseCandidatePath, "external scanner release input");
const releaseArtifactsReady = releaseCandidateArtifactsReady();
const currentCommit = git(["rev-parse", "HEAD"]) ?? "UNKNOWN";

const result = {
  schema_version: 1,
  artifact_type: "hexshield_v1_m4_external_scanner_qualification",
  ok: false,
  classification: missingRequired.length > 0
    ? "M4_EXTERNAL_SCANNER_QUALIFICATION_BLOCKED_TOOLING_UNAVAILABLE"
    : !releaseArtifactsReady
      ? "M4_EXTERNAL_SCANNER_QUALIFICATION_BLOCKED_RELEASE_CANDIDATE_ARTIFACT_MISSING"
      : "M4_EXTERNAL_SCANNER_QUALIFICATION_BLOCKED_SCANNER_REPORTS_MISSING",
  status: "BLOCKED_EXTERNAL",
  blocked_not_passed: true,
  started_at: startedAt,
  completed_at: new Date().toISOString(),
  commit: currentCommit,
  branch: git(["branch", "--show-current"]) ?? "UNKNOWN",
  tested_worktree_clean: (git(["status", "--porcelain"]) ?? "").trim() === "",
  package_name: packageJson.name,
  package_version: packageJson.version,
  release_candidate_created: false,
  release_candidate_claimed: false,
  production_approved: false,
  production_ready_claimed: false,
  qa_status: "QA_PENDING",
  qa_full_claimed: false,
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
    target_release_candidate_version: releaseCandidateStatus.target_release_candidate_version,
    image_digest_count: Array.isArray(releaseCandidateStatus.image_digests)
      ? releaseCandidateStatus.image_digests.length
      : 0,
    evidence_bundle_hash_present: isSha256Digest(releaseCandidateStatus.evidence_bundle_hash),
    offline_import_bundle_present: hasUsableText(releaseCandidateStatus.offline_import_bundle),
    release_artifacts_ready: releaseArtifactsReady,
  },
  required_tools: tools.filter((tool) => tool.required),
  optional_tools: tools.filter((tool) => !tool.required),
  missing_required_tools: missingRequired.map((tool) => tool.id),
  required_release_artifacts: [
    "exact 1.0.0-rc.N source commit",
    "release-candidate image digest set",
    "release-candidate offline import bundle",
    "release-candidate SBOM or image archive inputs",
    "approved scanner database freshness metadata",
  ],
  refusal_rules: {
    scanner_unavailable_is_not_pass: true,
    stale_scanner_evidence_is_not_current_release_evidence: true,
    release_candidate_missing_is_not_scannable: true,
    raw_scanner_output_retained: false,
    raw_secrets_printed: false,
    raw_dns01_values_printed: false,
    private_keys_printed: false,
  },
  next_action: missingRequired.length > 0
    ? "Install or provide approved Trivy, Grype, OSV Scanner, and Semgrep tooling, then rerun this gate against exact release-candidate artifacts."
    : !releaseArtifactsReady
      ? "Create or provide exact release-candidate artifacts before running external scanners."
      : "Run approved external scanner commands against the exact release-candidate artifacts with sanitized retained summaries and database freshness metadata.",
};
result.result_digest = createHash("sha256")
  .update(JSON.stringify({ ...result, result_digest: undefined }))
  .digest("hex");

if (evidencePath) {
  writeEvidence(evidencePath, result);
}

console.log(JSON.stringify(redactObject(result), null, 2));
process.exitCode = 3;

function inspectTool(tool) {
  const path = findOnPath(tool.command);
  const available = Boolean(path);
  const version = available ? versionOutput(tool.command) : null;
  return {
    id: tool.id,
    command: tool.command,
    purpose: tool.purpose,
    required: requiredTools.some((candidate) => candidate.id === tool.id),
    available,
    path: available ? path : null,
    version: version ? safeOneLine(version) : null,
  };
}

function findOnPath(command) {
  const pathValue = process.env.PATH ?? "";
  for (const directory of pathValue.split(delimiter).filter(Boolean)) {
    const candidate = resolve(directory, command);
    try {
      accessSync(candidate, constants.X_OK);
      return candidate;
    } catch {
      continue;
    }
  }
  return null;
}

function versionOutput(command) {
  const result = spawnSync(command, ["--version"], {
    cwd: repoRoot,
    encoding: "utf8",
    timeout: 15000,
    maxBuffer: 1024 * 1024,
  });
  return `${result.stdout ?? ""}\n${result.stderr ?? ""}`.trim();
}

function safeOneLine(value) {
  return redactSensitive(String(value ?? "").split(/\r?\n/).find(Boolean) ?? "");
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

function releaseCandidateArtifactsReady() {
  return releaseCandidateStatus.release_candidate_created === true
    && /^1\.0\.0-rc\.\d+$/.test(String(releaseCandidateStatus.target_release_candidate_version ?? ""))
    && isFullGitSha(releaseCandidateStatus.release_commit)
    && Array.isArray(releaseCandidateStatus.image_digests)
    && releaseCandidateStatus.image_digests.length > 0
    && uniqueStrings(releaseCandidateStatus.image_digests)
    && releaseCandidateStatus.image_digests.every(isSha256Digest)
    && isSha256Digest(releaseCandidateStatus.evidence_bundle_hash)
    && hasUsableText(releaseCandidateStatus.offline_import_bundle);
}

function hasUsableText(value) {
  const text = String(value ?? "").trim();
  return text.length > 0
    && !/^PENDING(?:_|$)/i.test(text)
    && !/^(?:TBD|TODO|PLACEHOLDER)$/i.test(text);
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
  writeFileSync(absolute, `${JSON.stringify(redactObject(value), null, 2)}\n`);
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
