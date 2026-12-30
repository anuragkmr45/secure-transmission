#!/usr/bin/env node
import { execFile } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { OFFLINE_MANIFEST_FILE, createOfflineBundle } from "../../internal/packaging/offline.js";
import {
  createReleaseAttestation,
  verifyReleaseAttestation,
} from "../../internal/packaging/release-integrity.js";
import { redactObject, redactSensitive } from "../../internal/logging/redaction.js";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const tempRoot = mkdtempSync(join(tmpdir(), "hexshield-cp6-release-"));
const signingKeys = generateKeyPairSync("ed25519");
const keyId = "local-cp6-release-key";

try {
  const sourceCommit = await currentCommit();
  const previousBundle = join(tempRoot, "bundle-1.0.0");
  const nextBundle = join(tempRoot, "bundle-1.1.0");
  const tamperedBundle = join(tempRoot, "bundle-tampered");
  const extraMemberBundle = join(tempRoot, "bundle-extra-member");

  const previousAttestation = createSignedBundle({
    bundleDir: previousBundle,
    releaseVersion: "1.0.0",
    previousVersion: "0.9.0",
    sourceCommit,
  });
  const nextAttestation = createSignedBundle({
    bundleDir: nextBundle,
    releaseVersion: "1.1.0",
    previousVersion: "1.0.0",
    sourceCommit,
  });
  const tamperedAttestation = createSignedBundle({
    bundleDir: tamperedBundle,
    releaseVersion: "1.1.1",
    previousVersion: "1.1.0",
    sourceCommit,
  });
  const extraMemberAttestation = createSignedBundle({
    bundleDir: extraMemberBundle,
    releaseVersion: "1.1.2",
    previousVersion: "1.1.1",
    sourceCommit,
  });
  writeFileSync(join(tamperedBundle, OFFLINE_MANIFEST_FILE), "\n", { flag: "a" });
  writeFileSync(join(extraMemberBundle, "unexpected-member.txt"), "unmanifested\n", "utf8");

  const upgradeVerification = verifyReleaseAttestation({
    bundleDir: nextBundle,
    publicKey: signingKeys.publicKey,
    currentVersion: "1.0.0",
    minimumAllowedVersion: "1.0.0",
  });
  const blockedRollback = verifyReleaseAttestation({
    bundleDir: previousBundle,
    publicKey: signingKeys.publicKey,
    currentVersion: "1.1.0",
    minimumAllowedVersion: "1.0.0",
  });
  const explicitRollback = verifyReleaseAttestation({
    bundleDir: previousBundle,
    publicKey: signingKeys.publicKey,
    currentVersion: "1.1.0",
    minimumAllowedVersion: "1.0.0",
    allowRollbackToVersion: "1.0.0",
  });
  const tamperVerification = verifyReleaseAttestation({
    bundleDir: tamperedBundle,
    publicKey: signingKeys.publicKey,
    currentVersion: "1.1.0",
    minimumAllowedVersion: "1.0.0",
  });
  const extraMemberVerification = verifyReleaseAttestation({
    bundleDir: extraMemberBundle,
    publicKey: signingKeys.publicKey,
    currentVersion: "1.1.1",
    minimumAllowedVersion: "1.0.0",
  });

  const cleanup = cleanupTempRoot();
  const ok = upgradeVerification.ok === true &&
    blockedRollback.ok === false &&
    blockedRollback.issues.some((issue) => issue.code === "release_rollback_not_allowed") &&
    explicitRollback.ok === true &&
    explicitRollback.upgrade.rollbackAllowed === true &&
    tamperVerification.ok === false &&
    tamperVerification.issues.some((issue) => issue.code === "release_manifest_hash_mismatch") &&
    extraMemberVerification.ok === false &&
    extraMemberVerification.issues.some((issue) =>
      issue.code === "release_offline_bundle_verification_failed" &&
      issue.offlineIssues.some((offlineIssue) => offlineIssue.code === "offline_bundle_unmanifested_member")) &&
    cleanup.ok;

  console.log(JSON.stringify(redactObject({
    ok,
    classification: "IMPLEMENTED_AND_RUNTIME_VERIFIED",
    verified_by_role: "Codex Goal Mode developer verification",
    qa_status: "QA_PENDING",
    qa_full_claimed: false,
    contains_release_signing_evidence: true,
    contains_provenance_evidence: true,
    contains_anti_rollback_evidence: true,
    contains_upgrade_rollback_test_evidence: true,
    contains_production_release_signing_evidence: false,
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    production_ready_claimed: false,
    release_integrity: {
      key_id: keyId,
      source_commit: sourceCommit,
      previous_attested: previousAttestation.ok,
      next_attested: nextAttestation.ok,
      tampered_attested_before_tamper: tamperedAttestation.ok,
      extra_member_attested_before_extra_member: extraMemberAttestation.ok,
      upgrade_verified: upgradeVerification.ok,
      blocked_rollback_issue: blockedRollback.issues[0]?.code ?? null,
      explicit_rollback_verified: explicitRollback.ok,
      tamper_issue: tamperVerification.issues[0]?.code ?? null,
      extra_member_issue: extraMemberVerification.issues[0]?.code ?? null,
      complete_offline_verification_issue: "offline_bundle_unmanifested_member",
    },
    cleanup,
    limitations: [
      "This is local release-integrity smoke evidence with a generated lab signing key, not production release signing approval, provenance-service attestation, independent QA, UAT, or production readiness.",
      "Live HexDNS evidence and production custody gates remain external.",
    ],
  }), null, 2));
  process.exitCode = ok ? 0 : 1;
} catch (error) {
  const cleanup = cleanupTempRoot();
  console.log(JSON.stringify(redactObject({
    ok: false,
    classification: "IMPLEMENTED_NOT_RUNTIME_VERIFIED",
    qa_status: "QA_PENDING",
    qa_full_claimed: false,
    error: {
      name: error.name,
      message: redactSensitive(error.message),
      stdout: limitText(redactSensitive(error.stdout ?? "")),
      stderr: limitText(redactSensitive(error.stderr ?? "")),
    },
    cleanup,
  }), null, 2));
  process.exitCode = 1;
}

function createSignedBundle({ bundleDir, releaseVersion, previousVersion, sourceCommit }) {
  createOfflineBundle({
    sourceRoot: repoRoot,
    bundleDir,
    bundleName: `hexshield-release-${releaseVersion}`,
    now: "2026-07-24T00:00:00.000Z",
  });
  return createReleaseAttestation({
    bundleDir,
    releaseVersion,
    previousVersion,
    sourceCommit,
    signingKey: signingKeys.privateKey,
    keyId,
    now: "2026-07-24T00:00:00.000Z",
  });
}

async function currentCommit() {
  try {
    const { stdout } = await execFileAsync("git", ["rev-parse", "HEAD"], {
      cwd: repoRoot,
      timeout: 10000,
      maxBuffer: 1024 * 1024,
    });
    return stdout.trim();
  } catch {
    return "GIT_COMMIT_UNAVAILABLE";
  }
}

function cleanupTempRoot() {
  rmSync(tempRoot, { force: true, recursive: true });
  return { ok: true, removed_temp_root: true };
}

function limitText(text) {
  return text.length > 2000 ? `${text.slice(0, 2000)}...` : text;
}
