#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";

import {
  displayHexdnsPath,
  redactHexdnsMessage,
  resolveHexdnsRepoRoot,
} from "./hexdns-paths.mjs";

const EXPECTED = Object.freeze({
  candidateCommit: "743109e78bb5789b21aae90dc9081108d158f91b",
  product: "HexDNS",
  productVersion: "0.22.0-rc3",
  managerOpenApiVersion: "0.22.0-rc3",
  schema: "hexdns-hexshield-integration-candidate-v1",
  apiVersion: "hexdns-hexshield-application-record-v1",
  contractSemanticVersion: "1.0.0",
  contractPackage: "contracts/hexdns-hexshield/v1",
  fixturesHash: "0c65486a986f04ad249ebd629ef7a74e4707bd22c926c3965a2255ea02988f0c",
  contractFileHashes: {
    "contracts/hexdns-hexshield/v1/README.md": "7a95c94c98aa4f0105154a7abb24951dd13bc842864aa63dda61e37e466e9ffb",
    "contracts/hexdns-hexshield/v1/openapi.yaml": "0ae97a2244b25caacea8f326a71af524c58c0a453230116a5ca61d26855025f7",
    "contracts/hexdns-hexshield/v1/error-codes.json": "c94b71218e2f1d377b84cc86fc48950b0f564769e143518436790fa35f70df4f",
    "contracts/hexdns-hexshield/v1/schemas/dns01-requests.schema.json": "dd91368d851e8e546c4805e20283df52eab2468a78e647b4c1a699510c692609",
    "contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json": "1c710d1778dea43fbd79b153a901f7ded1f0cf1806eaafd2cc077915c4bcf76a",
    "contracts/hexdns-hexshield/v1/schemas/hexshield-application-record-request.schema.json": "4d4d9a0aeccf24502aa6db64dd6a9351041e0b042eeb1ec10f8d8d33b48c3a82",
    "contracts/hexdns-hexshield/v1/schemas/hexshield-application-record-result.schema.json": "f5c401fa80dc0d06fc006009220640e42012b5ee3b25baf2bdfd94f2211d67d9",
  },
});

const checks = [];
const issues = [];

let hexdnsRoot = null;
let candidatePath = null;
let candidate = null;
let observedHead = null;
let branch = null;
let validatorResult = "NOT_RUN";

try {
  hexdnsRoot = resolveHexdnsRepoRoot(process.env.HEXDNS_REPO_ROOT);
  candidatePath = `${hexdnsRoot}/evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`;

  check("hexdns_repo_exists", existsSync(hexdnsRoot), { hexdnsRoot: displayHexdnsPath(hexdnsRoot, hexdnsRoot) });
  check("candidate_manifest_exists", existsSync(candidatePath), { candidatePath: displayHexdnsPath(candidatePath, hexdnsRoot) });
  candidate = readJson(candidatePath);

  branch = git(["branch", "--show-current"]).trim();
  observedHead = git(["rev-parse", "HEAD"]).trim();
  const porcelain = git(["status", "--porcelain=v1", "-uall"]);
  check("hexdns_worktree_clean", porcelain.trim() === "", { dirty: porcelain.trim() !== "" });
  check("pinned_candidate_commit_exists", gitCommitExists(EXPECTED.candidateCommit));
  check("pinned_candidate_commit_is_ancestor_of_head", gitCommitAncestor(EXPECTED.candidateCommit, "HEAD"), {
    observedHead,
  });

  check("candidate_schema", candidate.schema === EXPECTED.schema, { observed: candidate.schema });
  check("candidate_integration_flag", candidate.integration_candidate === true);
  check("candidate_commit", candidate.hexdns_commit_sha === EXPECTED.candidateCommit, {
    observed: candidate.hexdns_commit_sha,
  });
  check("candidate_product", candidate.product === EXPECTED.product, { observed: candidate.product });
  check("candidate_product_version", candidate.product_version === EXPECTED.productVersion, {
    observed: candidate.product_version,
  });
  check("candidate_manager_openapi_version", candidate.manager_openapi_version === EXPECTED.managerOpenApiVersion, {
    observed: candidate.manager_openapi_version,
  });
  check("candidate_contract_semver", candidate.contract_semantic_version === EXPECTED.contractSemanticVersion, {
    observed: candidate.contract_semantic_version,
  });
  check("candidate_api_version", candidate.api_version === EXPECTED.apiVersion, { observed: candidate.api_version });
  check("candidate_contract_package", candidate.contract_package === EXPECTED.contractPackage, {
    observed: candidate.contract_package,
  });
  check("candidate_fixtures_hash", candidate.fixtures_hash === EXPECTED.fixturesHash, {
    observed: candidate.fixtures_hash,
  });
  check("candidate_release_boundary", candidate.release_eligibility === "not_production_ready_bounded_integration_candidate", {
    observed: candidate.release_eligibility,
  });

  checkManifestHash("contracts/hexdns-hexshield/v1/README.md", candidate.contract_file_hashes);
  checkManifestHash("contracts/hexdns-hexshield/v1/openapi.yaml", candidate.contract_file_hashes);
  checkManifestHash("contracts/hexdns-hexshield/v1/error-codes.json", candidate.contract_file_hashes);
  checkManifestHash("contracts/hexdns-hexshield/v1/schemas/dns01-requests.schema.json", Object.values(candidate.request_response_schema_hashes ?? {}));
  checkManifestHash("contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json", Object.values(candidate.request_response_schema_hashes ?? {}));
  checkManifestHash("contracts/hexdns-hexshield/v1/schemas/hexshield-application-record-request.schema.json", Object.values(candidate.request_response_schema_hashes ?? {}));
  checkManifestHash("contracts/hexdns-hexshield/v1/schemas/hexshield-application-record-result.schema.json", Object.values(candidate.request_response_schema_hashes ?? {}));

  const changedAfterPin = git([
    "diff",
    "--name-only",
    `${EXPECTED.candidateCommit}..HEAD`,
    "--",
    EXPECTED.contractPackage,
  ]).trim().split("\n").filter(Boolean);
  check("contract_package_unchanged_after_pin", changedAfterPin.length === 0, { changedAfterPin });

  execFileSync("python3", [`${hexdnsRoot}/scripts/quality/check_hexshield_contract_candidate.py`], {
    cwd: hexdnsRoot,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  validatorResult = "PASS";
  check("hexdns_owned_candidate_validator", true);
} catch (error) {
  const message = redactHexdnsMessage(error.message, hexdnsRoot);
  issues.push(message);
  check("candidate_pin_script_completed", false, { error: message });
}

const failed = checks.filter((entry) => !entry.ok);
const body = {
  ok: failed.length === 0,
  status: failed.length === 0 ? "PASS" : "FAIL",
  classification: "STABLE_CONTRACT_PIN_VERIFIED_READ_ONLY",
  hexdns_repo_root: hexdnsRoot ? displayHexdnsPath(hexdnsRoot, hexdnsRoot) : "UNRESOLVED_HEXDNS_ROOT",
  branch,
  observed_head: observedHead,
  pinned_candidate_commit: EXPECTED.candidateCommit,
  contract_package: EXPECTED.contractPackage,
  contract_version: EXPECTED.apiVersion,
  product_version: EXPECTED.productVersion,
  manager_openapi_version: EXPECTED.managerOpenApiVersion,
  validator_result: validatorResult,
  contains_live_hexdns_evidence: false,
  contains_human_qa_signoff: false,
  production_ready_claimed: false,
  production_gate_eligible: false,
  generic_record_crud_substitute_allowed: false,
  checks,
  failed_checks: failed.map((entry) => entry.name),
  issues,
};

console.log(JSON.stringify(body, null, 2));
process.exitCode = body.ok ? 0 : 1;

function check(name, ok, details = {}) {
  checks.push({ name, ok: Boolean(ok), ...details });
}

function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

function sha256(path) {
  return createHash("sha256").update(readFileSync(`${hexdnsRoot}/${path}`)).digest("hex");
}

function checkManifestHash(path, manifestEntries = []) {
  const expectedHash = EXPECTED.contractFileHashes[path];
  const manifestEntry = manifestEntries.find((entry) => entry?.path === path);
  check(`candidate_manifest_hash:${path}`, manifestEntry?.sha256 === expectedHash, {
    observed: manifestEntry?.sha256 ?? null,
  });
  check(`filesystem_hash:${path}`, sha256(path) === expectedHash);
}

function git(args) {
  return execFileSync("git", ["-C", hexdnsRoot, ...args], { encoding: "utf8" });
}

function gitCommitExists(commit) {
  try {
    git(["cat-file", "-e", `${commit}^{commit}`]);
    return true;
  } catch {
    return false;
  }
}

function gitCommitAncestor(commit, head) {
  try {
    git(["merge-base", "--is-ancestor", commit, head]);
    return true;
  } catch {
    return false;
  }
}
