#!/usr/bin/env node
import { execFileSync, spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign, verify } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { redactObject, redactSensitive } from "../../internal/logging/redaction.js";
import { resolveRepoInputPath } from "./repo-paths.mjs";

const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const npmCommand = process.platform === "win32" ? "npm.cmd" : "npm";
const startedAt = new Date().toISOString();
const evidencePath = process.env.HEXSHIELD_M4_SUPPLY_CHAIN_EVIDENCE_PATH ?? null;
const releaseSignoffPath = resolveRepoInputPath(
  process.env.HEXSHIELD_M4_RELEASE_SIGNOFF_PATH ?? "evidence/approvals/release-signoff.json",
  "Release supply-chain signoff input",
);

const gates = [
  {
    id: "supply_chain_policy",
    command: npmCommand,
    args: ["run", "qa:supply-chain"],
    expect: (json) => json?.classification === "PASSED" && json?.production_gate_eligible === false,
  },
  {
    id: "release_integrity_lab_attestation",
    command: npmCommand,
    args: ["run", "cp6:release-integrity-smoke"],
    expect: (json) => json?.ok === true &&
      json?.contains_release_signing_evidence === true &&
      json?.contains_production_release_signing_evidence === false &&
      json?.contains_human_qa_signoff === false &&
      json?.production_ready_claimed === false,
  },
];

const gateResults = [];
for (const gate of gates) {
  gateResults.push(runGate(gate));
  if (gateResults.at(-1).status !== "PASSED") {
    break;
  }
}

const packageJson = readJson("package.json");
const packageLock = readJson("package-lock.json");
const releaseSignoff = readJson(releaseSignoffPath);
const releaseSignoffIssues = validatePendingReleaseSignoff(releaseSignoff);
const releaseSignoffResult = {
  path: releaseSignoffPath,
  ok: releaseSignoffIssues.length === 0,
  status: releaseSignoff.status,
  approved: releaseSignoff.approved,
  production_release_signing_approved: releaseSignoff.production_release_signing_approved,
  production_ready_claimed: releaseSignoff.production_ready_claimed,
  issues: releaseSignoffIssues,
};
const sbom = createSbomSummary(packageJson, packageLock);
const licenseInventory = createLicenseInventory(packageLock);
const imageInventory = createImageInventory();
const sourceDigest = createTrackedSourceDigest();
const provenance = {
  source_commit: git(["rev-parse", "HEAD"]) ?? "UNKNOWN",
  branch: git(["branch", "--show-current"]) ?? "UNKNOWN",
  working_tree_clean: (git(["status", "--porcelain"]) ?? "").trim() === "",
  package_name: packageJson.name,
  package_version: packageJson.version,
  source_digest_sha256: sourceDigest.digest,
  tracked_file_count: sourceDigest.file_count,
  generated_by: "scripts/qa/release-supply-chain.mjs",
};
const signedChecksums = createLocalLabSignature({
  sbom_digest: sbom.component_digest_sha256,
  license_digest: licenseInventory.inventory_digest_sha256,
  image_digest: imageInventory.inventory_digest_sha256,
  source_digest: sourceDigest.digest,
  source_commit: provenance.source_commit,
});
const supplyChainGate = gateResults.find((result) => result.id === "supply_chain_policy");
const vulnerabilityReport = {
  status: supplyChainGate?.status === "PASSED" ? "LOCAL_POLICY_PASS" : "FAILED",
  npm_audit: supplyChainGate?.summary?.vulnerabilities ?? null,
  external_scanners: supplyChainGate?.summary?.external_scanners ?? {
    trivy: "BLOCKED_TOOL_UNAVAILABLE",
    grype: "BLOCKED_TOOL_UNAVAILABLE",
    osv_scanner: "BLOCKED_TOOL_UNAVAILABLE",
  },
  evidence_source: "npm run qa:supply-chain",
};

const ok = gateResults.length === gates.length &&
  gateResults.every((result) => result.status === "PASSED") &&
  releaseSignoffResult.ok === true &&
  provenance.working_tree_clean === true &&
  sbom.component_count > 0 &&
  imageInventory.all_runtime_images_pinned === true &&
  signedChecksums.verified === true;
const failureClassification = provenance.working_tree_clean === false
  ? "M4_LOCAL_RELEASE_SUPPLY_CHAIN_EVIDENCE_FAILED_DIRTY_WORKTREE"
  : "M4_LOCAL_RELEASE_SUPPLY_CHAIN_EVIDENCE_FAILED";

const result = {
  schema_version: 1,
  artifact_type: "hexshield_v1_m4_local_release_supply_chain_evidence",
  ok,
  classification: ok
    ? "M4_LOCAL_RELEASE_SUPPLY_CHAIN_EVIDENCE_PASSED_WITH_EXTERNAL_APPROVALS_PENDING"
    : failureClassification,
  started_at: startedAt,
  completed_at: new Date().toISOString(),
  commit: provenance.source_commit,
  branch: provenance.branch,
  tested_worktree_clean: provenance.working_tree_clean,
  qa_status: "QA_PENDING",
  release_candidate_creation_allowed: false,
  release_candidate_created: false,
  release_candidate_claimed: false,
  production_approved: false,
  production_ready_claimed: false,
  qa_full_claimed: false,
  contains_sbom_evidence: true,
  contains_vulnerability_report_evidence: true,
  contains_license_inventory_evidence: true,
  contains_provenance_evidence: true,
  contains_signed_checksum_evidence: true,
  contains_production_release_signing_evidence: false,
  contains_live_hexdns_evidence: false,
  contains_human_qa_signoff: false,
  contains_human_uat_signoff: false,
  contains_production_hardware_custody_evidence: false,
  production_gate_eligible: false,
  gates: gateResults,
  sbom,
  vulnerability_report: vulnerabilityReport,
  release_signoff: releaseSignoffResult,
  license_inventory: licenseInventory,
  image_inventory: imageInventory,
  provenance,
  source_tree_state: {
    clean_required_for_release_evidence: true,
    working_tree_clean: provenance.working_tree_clean,
    source_digest_bound_to_commit: provenance.working_tree_clean === true,
  },
  signed_checksums: signedChecksums,
  external_gates: [
    {
      id: "production_release_signing",
      status: "PENDING_HUMAN_APPROVAL",
      reason: "Local lab signing proves verification mechanics only; production signing authority, key custody, signer identity, and release-owner approval remain absent.",
    },
    {
      id: "external_scanners",
      status: "BLOCKED_EXTERNAL",
      reason: "Pinned external scanner reports require available Trivy, Grype, OSV Scanner, and Semgrep tooling or approved equivalent evidence for the exact release candidate.",
    },
    {
      id: "release_candidate_artifact",
      status: "BLOCKED_EXTERNAL",
      reason: "No exact 1.0.0-rc.N artifact, image digest set, offline import bundle, or release-owner approval exists.",
    },
  ],
  limitations: [
    "This is local release supply-chain evidence for the current commit, not a created release candidate.",
    "Release supply-chain evidence is valid only when generated from a clean committed source tree.",
    "The local Ed25519 signature is generated only to prove checksum binding and verification mechanics; it is not production release signing approval.",
    "External scanner gaps, production signing/provenance approval, live HexDNS, production custody, independent QA, UAT, and production approval remain pending.",
  ],
};
result.result_digest = createHash("sha256")
  .update(JSON.stringify({ ...result, result_digest: undefined }))
  .digest("hex");

if (evidencePath) {
  writeEvidence(evidencePath, result);
}

console.log(JSON.stringify(redactObject(result), null, 2));
process.exitCode = ok ? 0 : 1;

function runGate(gate) {
  const started = Date.now();
  const child = spawnSync(gate.command, gate.args, {
    cwd: repoRoot,
    encoding: "utf8",
    env: process.env,
    timeout: 300000,
    maxBuffer: 30 * 1024 * 1024,
  });
  const output = `${child.stdout ?? ""}\n${child.stderr ?? ""}`;
  const json = parseFirstJson(output);
  const status = child.error
    ? "FAILED"
    : child.status === 0 && gate.expect(json) ? "PASSED" : "FAILED";
  return {
    id: gate.id,
    status,
    command: [gate.command, ...gate.args].join(" "),
    duration_ms: Date.now() - started,
    exit_code: child.status,
    summary: summarizeJson(json),
    output_tail: safeTail(output),
    error: child.error ? redactSensitive(child.error.message) : null,
  };
}

function createSbomSummary(packageJson, packageLock) {
  const packages = Object.entries(packageLock.packages ?? {})
    .filter(([path]) => path !== "")
    .map(([path, metadata]) => ({
      path,
      name: metadata.name ?? packageNameFromPath(path),
      version: metadata.version ?? "UNKNOWN",
      dev: metadata.dev === true,
      optional: metadata.optional === true,
      license: metadata.license ?? "UNKNOWN",
    }))
    .sort((left, right) => `${left.name}@${left.version}`.localeCompare(`${right.name}@${right.version}`));
  return {
    format: "package-lock-summary",
    source: "package-lock.json",
    root_package: {
      name: packageJson.name,
      version: packageJson.version,
      license: packageJson.license ?? "UNDECLARED",
    },
    component_count: packages.length,
    production_component_count: packages.filter((component) => component.dev !== true).length,
    development_component_count: packages.filter((component) => component.dev === true).length,
    component_digest_sha256: sha256Json(packages),
  };
}

function createLicenseInventory(packageLock) {
  const counts = {};
  for (const [path, metadata] of Object.entries(packageLock.packages ?? {})) {
    if (path === "") {
      continue;
    }
    const license = metadata.license ?? "UNKNOWN";
    counts[license] = (counts[license] ?? 0) + 1;
  }
  const inventory = Object.entries(counts)
    .map(([license, count]) => ({ license, count }))
    .sort((left, right) => left.license.localeCompare(right.license));
  return {
    source: "package-lock.json",
    package_count: inventory.reduce((sum, item) => sum + item.count, 0),
    unique_license_count: inventory.length,
    unknown_license_count: counts.UNKNOWN ?? 0,
    inventory,
    inventory_digest_sha256: sha256Json(inventory),
  };
}

function createImageInventory() {
  const sources = [
    "deploy/compose/docker-compose.yml",
    "deploy/helm/hexshield/values.yaml",
    "deploy/docker/node-runtime.Dockerfile",
    "deploy/docker/step-ca.Dockerfile",
  ];
  const references = [];
  for (const source of sources) {
    const text = readFileSync(resolve(repoRoot, source), "utf8");
    for (const match of text.matchAll(/^\s+image:\s+([^\s#]+)\s*$/gm)) {
      const kind = source.includes("/helm/") ? "helm_values_image" : "compose_image";
      references.push({ source, kind, reference: match[1] });
    }
    for (const match of text.matchAll(/^FROM\s+([^\s]+)(?:\s+AS\s+\S+)?\s*$/gim)) {
      references.push({ source, kind: "dockerfile_from", reference: match[1] });
    }
  }
  const runtimeImages = references.filter((item) => item.kind === "compose_image");
  const helmImages = references.filter((item) => item.kind === "helm_values_image");
  const pinned = runtimeImages.filter((item) => item.reference.includes("@sha256:"));
  const pinnedHelmImages = helmImages.filter((item) => item.reference.includes("@sha256:"));
  const approvedLocalBuilt = runtimeImages.filter((item) =>
    ["hexshield/node-runtime:0.17.2-s17c", "hexshield/step-ca:0.30.2-go1.26.2-s17c"].includes(item.reference));
  const inventory = references.sort((left, right) =>
    `${left.source}:${left.kind}:${left.reference}`.localeCompare(`${right.source}:${right.kind}:${right.reference}`));
  return {
    sources,
    reference_count: inventory.length,
    runtime_image_count: runtimeImages.length,
    digest_pinned_runtime_image_count: pinned.length,
    approved_local_built_runtime_image_count: approvedLocalBuilt.length,
    all_runtime_images_pinned: pinned.length + approvedLocalBuilt.length === runtimeImages.length,
    helm_image_count: helmImages.length,
    digest_pinned_helm_image_count: pinnedHelmImages.length,
    all_helm_images_digest_pinned: pinnedHelmImages.length === helmImages.length,
    inventory_digest_sha256: sha256Json(inventory),
  };
}

function createTrackedSourceDigest() {
  const files = (git(["ls-files"]) ?? "")
    .split(/\r?\n/)
    .filter(Boolean)
    .sort();
  const hash = createHash("sha256");
  for (const path of files) {
    const absolute = resolve(repoRoot, path);
    if (!existsSync(absolute)) {
      continue;
    }
    hash.update(path);
    hash.update("\0");
    hash.update(readFileSync(absolute));
    hash.update("\0");
  }
  return {
    digest: hash.digest("hex"),
    file_count: files.length,
  };
}

function createLocalLabSignature(payload) {
  const keys = generateKeyPairSync("ed25519");
  const canonical = Buffer.from(canonicalJson(payload));
  const signature = sign(null, canonical, keys.privateKey);
  const verified = verify(null, canonical, keys.publicKey, signature);
  return {
    mode: "LOCAL_LAB_SIGNATURE_ONLY",
    algorithm: "Ed25519",
    key_id: "local-m4-release-supply-chain-key",
    payload_sha256: sha256String(canonical.toString("utf8")),
    signature_sha256: createHash("sha256").update(signature).digest("hex"),
    verified,
    production_release_signing: false,
    private_key_exported: false,
  };
}

function validatePendingReleaseSignoff(signoff) {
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
  if (signoff.production_release_signing_approved === true) {
    issues.push("production_release_signing_approved must remain false");
  }
  if (signoff.production_ready_claimed === true) {
    issues.push("production readiness must not be claimed");
  }
  if (hasUsablePendingText(signoff.release_commit) || hasUsablePendingText(signoff.evidence_bundle_hash)) {
    issues.push("release and evidence binding must remain pending");
  }
  if (Array.isArray(signoff.image_digests) && signoff.image_digests.length > 0) {
    issues.push("image_digests must remain empty until release approval");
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

function summarizeJson(json) {
  if (!json || typeof json !== "object") {
    return null;
  }
  return {
    ok: json.ok ?? null,
    classification: json.classification ?? null,
    vulnerabilities: json.vulnerabilities ?? json.npm_audit ?? null,
    external_scanners: json.external_scanners ?? null,
    production_gate_eligible: json.production_gate_eligible ?? false,
    contains_production_release_signing_evidence: json.contains_production_release_signing_evidence ?? false,
    production_ready_claimed: json.production_ready_claimed ?? false,
    qa_full_claimed: json.qa_full_claimed ?? false,
  };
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

function parseFirstJson(text) {
  const source = String(text ?? "");
  const start = source.indexOf("{");
  if (start === -1) {
    return null;
  }
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let index = start; index < source.length; index += 1) {
    const char = source[index];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (char === "\\") {
        escaped = true;
      } else if (char === "\"") {
        inString = false;
      }
      continue;
    }
    if (char === "\"") {
      inString = true;
    } else if (char === "{") {
      depth += 1;
    } else if (char === "}") {
      depth -= 1;
      if (depth === 0) {
        try {
          return JSON.parse(source.slice(start, index + 1));
        } catch {
          return null;
        }
      }
    }
  }
  return null;
}

function safeTail(text) {
  return redactSensitive(String(text ?? "").slice(-3000));
}

function git(args) {
  try {
    return execFileSync("git", args, {
      cwd: repoRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return null;
  }
}

function readJson(path) {
  return JSON.parse(readFileSync(resolveRepoInputPath(path, "Release supply-chain input"), "utf8"));
}

function hasUsablePendingText(value) {
  const text = String(value ?? "").trim();
  return text.length > 0
    && !/^PENDING(?:_|$)/i.test(text)
    && !/^PENDING_RELEASE_CANDIDATE$/i.test(text)
    && !/^(?:TBD|TODO|PLACEHOLDER)$/i.test(text);
}

function packageNameFromPath(path) {
  return path.split("node_modules/").pop() ?? path;
}

function sha256Json(value) {
  return sha256String(canonicalJson(value));
}

function sha256String(value) {
  return createHash("sha256").update(value).digest("hex");
}

function canonicalJson(value) {
  return JSON.stringify(sortJson(value));
}

function sortJson(value) {
  if (Array.isArray(value)) {
    return value.map(sortJson);
  }
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([key, item]) => [key, sortJson(item)]));
  }
  return value;
}
