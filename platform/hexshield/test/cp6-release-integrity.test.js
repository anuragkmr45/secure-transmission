import { execFileSync, spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { readFile } from "node:fs/promises";
import test from "node:test";
import assert from "node:assert/strict";

import { OFFLINE_MANIFEST_FILE, createOfflineBundle } from "../internal/packaging/offline.js";
import {
  RELEASE_ATTESTATION_FILE,
  createReleaseAttestation,
  verifyReleaseAttestation,
} from "../internal/packaging/release-integrity.js";

const repoRoot = fileURLToPath(new URL("../", import.meta.url));
const cli = new URL("../cmd/hexshield/hexshield.js", import.meta.url).pathname;
const packagePath = new URL("../package.json", import.meta.url);
const secretScanPath = new URL("../scripts/secret-scan.js", import.meta.url);
const smokePath = new URL("../scripts/cp6/release-integrity-smoke.mjs", import.meta.url);

test("CP6 release attestation verifies signed provenance and anti-rollback rules", (t) => {
  const bundleDir = mkdtempSync(join(tmpdir(), "hexshield-release-"));
  t.after(() => rmSync(bundleDir, { force: true, recursive: true }));
  const keys = generateKeyPairSync("ed25519");

  createOfflineBundle({
    sourceRoot: repoRoot,
    bundleDir,
    bundleName: "hexshield-release-test",
    now: "2026-07-24T00:00:00.000Z",
  });
  const attestation = createReleaseAttestation({
    bundleDir,
    releaseVersion: "1.1.0",
    previousVersion: "1.0.0",
    sourceCommit: "0123456789abcdef",
    signingKey: keys.privateKey,
    keyId: "test-release-key",
    now: "2026-07-24T00:00:00.000Z",
  });
  const verified = verifyReleaseAttestation({
    bundleDir,
    publicKey: keys.publicKey,
    currentVersion: "1.0.0",
    minimumAllowedVersion: "1.0.0",
    now: "2026-07-24T00:00:00.000Z",
  });

  assert.equal(attestation.ok, true);
  assert.equal(verified.ok, true);
  assert.equal(verified.releaseVersion, "1.1.0");
  assert.equal(verified.security.externalNetworkAccessed, false);
  assert.doesNotMatch(JSON.stringify(verified), /Authorization|Bearer|client_secret|password\s*[:=]|private_key|raw_dns01/i);
});

test("CP6 release attestation detects tampering and unauthorized rollback", (t) => {
  const bundleDir = mkdtempSync(join(tmpdir(), "hexshield-release-"));
  t.after(() => rmSync(bundleDir, { force: true, recursive: true }));
  const keys = generateKeyPairSync("ed25519");

  createOfflineBundle({
    sourceRoot: repoRoot,
    bundleDir,
    bundleName: "hexshield-release-test",
    now: "2026-07-24T00:00:00.000Z",
  });
  createReleaseAttestation({
    bundleDir,
    releaseVersion: "1.0.0",
    previousVersion: "0.9.0",
    sourceCommit: "0123456789abcdef",
    signingKey: keys.privateKey,
    keyId: "test-release-key",
    now: "2026-07-24T00:00:00.000Z",
  });
  const rollback = verifyReleaseAttestation({
    bundleDir,
    publicKey: keys.publicKey,
    currentVersion: "1.1.0",
    minimumAllowedVersion: "1.0.0",
  });
  const explicitRollback = verifyReleaseAttestation({
    bundleDir,
    publicKey: keys.publicKey,
    currentVersion: "1.1.0",
    minimumAllowedVersion: "1.0.0",
    allowRollbackToVersion: "1.0.0",
  });
  writeFileSync(join(bundleDir, OFFLINE_MANIFEST_FILE), "\n", { flag: "a" });
  const tampered = verifyReleaseAttestation({
    bundleDir,
    publicKey: keys.publicKey,
    currentVersion: "1.0.0",
    minimumAllowedVersion: "1.0.0",
  });

  assert.equal(rollback.ok, false);
  assert.equal(rollback.issues[0].code, "release_rollback_not_allowed");
  assert.equal(explicitRollback.ok, true);
  assert.equal(explicitRollback.upgrade.rollbackAllowed, true);
  assert.equal(tampered.ok, false);
  assert.equal(tampered.issues[0].code, "release_manifest_hash_mismatch");
});

test("CP6 release attestation rejects post-attestation unmanifested bundle members", (t) => {
  const bundleDir = mkdtempSync(join(tmpdir(), "hexshield-release-extra-"));
  t.after(() => rmSync(bundleDir, { force: true, recursive: true }));
  const keys = generateKeyPairSync("ed25519");

  createOfflineBundle({
    sourceRoot: repoRoot,
    bundleDir,
    bundleName: "hexshield-release-test",
    now: "2026-07-24T00:00:00.000Z",
  });
  createReleaseAttestation({
    bundleDir,
    releaseVersion: "1.1.0",
    previousVersion: "1.0.0",
    sourceCommit: "0123456789abcdef",
    signingKey: keys.privateKey,
    keyId: "test-release-key",
    now: "2026-07-24T00:00:00.000Z",
  });
  writeFileSync(join(bundleDir, "unexpected-member.txt"), "unmanifested\n", "utf8");

  const verification = verifyReleaseAttestation({
    bundleDir,
    publicKey: keys.publicKey,
    currentVersion: "1.0.0",
    minimumAllowedVersion: "1.0.0",
  });
  const releaseIssue = verification.issues.find((issue) => issue.code === "release_offline_bundle_verification_failed");

  assert.equal(verification.ok, false);
  assert.ok(releaseIssue);
  assert.ok(releaseIssue.offlineIssues.some((issue) => issue.code === "offline_bundle_unmanifested_member" && issue.path === "unexpected-member.txt"));
  assert.doesNotMatch(JSON.stringify(verification), /Authorization|Bearer|client_secret|password\s*[:=]|private_key|raw_dns01/i);
});

test("CP6 release attestation rejects symlinks without following the target", (t) => {
  const bundleDir = mkdtempSync(join(tmpdir(), "hexshield-release-link-"));
  t.after(() => rmSync(bundleDir, { force: true, recursive: true }));
  const keys = generateKeyPairSync("ed25519");

  createOfflineBundle({
    sourceRoot: repoRoot,
    bundleDir,
    bundleName: "hexshield-release-test",
    now: "2026-07-24T00:00:00.000Z",
  });
  createReleaseAttestation({
    bundleDir,
    releaseVersion: "1.1.0",
    previousVersion: "1.0.0",
    sourceCommit: "0123456789abcdef",
    signingKey: keys.privateKey,
    keyId: "test-release-key",
    now: "2026-07-24T00:00:00.000Z",
  });
  rmSync(join(bundleDir, "README.md"));
  symlinkSync(join(bundleDir, "missing-target-that-must-not-be-read"), join(bundleDir, "README.md"));

  const verification = verifyReleaseAttestation({
    bundleDir,
    publicKey: keys.publicKey,
    currentVersion: "1.0.0",
    minimumAllowedVersion: "1.0.0",
  });
  const releaseIssue = verification.issues.find((issue) => issue.code === "release_offline_bundle_verification_failed");
  const offlineCodes = releaseIssue.offlineIssues.map((issue) => issue.code);

  assert.equal(verification.ok, false);
  assert.ok(offlineCodes.includes("offline_bundle_symlink_rejected"));
  assert.ok(offlineCodes.includes("offline_artifact_symlink_rejected"));
  assert.ok(!offlineCodes.includes("offline_artifact_missing"));
  assert.doesNotMatch(JSON.stringify(verification), /missing-target-that-must-not-be-read.+ENOENT/i);
});

test("CP6 package CLI verify-signed enforces complete signed verification without mutating metadata", (t) => {
  const tempRoot = mkdtempSync(join(tmpdir(), "hexshield-release-cli-"));
  const bundleDir = join(tempRoot, "bundle");
  t.after(() => rmSync(tempRoot, { force: true, recursive: true }));
  const keys = generateKeyPairSync("ed25519");
  const publicKeyPath = join(tempRoot, "release-public.pem");

  createOfflineBundle({
    sourceRoot: repoRoot,
    bundleDir,
    bundleName: "hexshield-release-test",
    now: "2026-07-24T00:00:00.000Z",
  });
  createReleaseAttestation({
    bundleDir,
    releaseVersion: "1.1.0",
    previousVersion: "1.0.0",
    sourceCommit: "0123456789abcdef",
    signingKey: keys.privateKey,
    keyId: "test-release-key",
    now: "2026-07-24T00:00:00.000Z",
  });
  writeFileSync(publicKeyPath, keys.publicKey.export({ type: "spki", format: "pem" }), "utf8");

  const success = JSON.parse(execFileSync(process.execPath, [
    cli,
    "package",
    "verify-signed",
    "--bundle-dir",
    bundleDir,
    "--public-key",
    publicKeyPath,
    "--current-version",
    "1.0.0",
    "--minimum-allowed-version",
    "1.0.0",
    "--json",
  ], { encoding: "utf8" }));
  assert.equal(success.ok, true);
  assert.equal(success.result.ok, true);

  const manifestBefore = readFileSync(join(bundleDir, OFFLINE_MANIFEST_FILE), "utf8");
  const attestationBefore = readFileSync(join(bundleDir, RELEASE_ATTESTATION_FILE), "utf8");
  writeFileSync(join(bundleDir, "unexpected-member.txt"), "unmanifested\n", "utf8");
  const failure = spawnSync(process.execPath, [
    cli,
    "package",
    "verify-signed",
    "--bundle-dir",
    bundleDir,
    "--public-key",
    publicKeyPath,
    "--current-version",
    "1.0.0",
    "--minimum-allowed-version",
    "1.0.0",
    "--json",
  ], { encoding: "utf8" });

  assert.equal(failure.status, 1);
  assert.match(failure.stdout, /offline_bundle_unmanifested_member/);
  assert.equal(readFileSync(join(bundleDir, OFFLINE_MANIFEST_FILE), "utf8"), manifestBefore);
  assert.equal(readFileSync(join(bundleDir, RELEASE_ATTESTATION_FILE), "utf8"), attestationBefore);
  assert.doesNotMatch(`${failure.stdout}\n${failure.stderr}`, /Authorization|Bearer|client_secret|password\s*[:=]|private_key|raw_dns01/i);
});

test("CP6 release integrity smoke is exposed and scanned", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const secretScan = await readFile(secretScanPath, "utf8");
  const smoke = await readFile(smokePath, "utf8");

  assert.equal(packageJson.scripts["cp6:release-integrity-smoke"], "node scripts/cp6/release-integrity-smoke.mjs");
  assert.match(secretScan, /scripts\/cp6\/release-integrity-smoke\.mjs/);
  assert.match(smoke, /createReleaseAttestation/);
  assert.match(smoke, /verifyReleaseAttestation/);
  assert.match(smoke, /release_rollback_not_allowed/);
  assert.match(smoke, /release_manifest_hash_mismatch/);
  assert.match(smoke, /offline_bundle_unmanifested_member/);
  assert.match(smoke, /contains_production_release_signing_evidence:\s*false/);
  assert.doesNotMatch(smoke, /Authorization|Bearer|client_secret|password\s*[:=]|private_key|raw_dns01/i);
  assert.match(RELEASE_ATTESTATION_FILE, /release-attestation\.hexshield\.json/);
});
