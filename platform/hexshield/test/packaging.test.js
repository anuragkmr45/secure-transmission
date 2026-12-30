import { execFileSync } from "node:child_process";
import { appendFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  OFFLINE_CHECKSUMS_FILE,
  OFFLINE_MANIFEST_FILE,
  OFFLINE_METRICS_FILE,
  OFFLINE_SBOM_FILE,
  createOfflineBundle,
  verifyOfflineBundle,
} from "../internal/packaging/offline.js";

const repoRoot = fileURLToPath(new URL("../", import.meta.url));
const cli = new URL("../cmd/hexshield/hexshield.js", import.meta.url).pathname;
const fixedNow = "2026-06-19T04:00:00.000Z";

test("offline bundle creation writes manifest, checksums, SBOM, docs, and metrics", (t) => {
  const bundleDir = mkdtempSync(join(tmpdir(), "hexshield-offline-"));
  t.after(() => rmSync(bundleDir, { force: true, recursive: true }));

  const result = createOfflineBundle({
    sourceRoot: repoRoot,
    bundleDir,
    bundleName: "hexshield-test",
    now: fixedNow,
  });
  const manifest = JSON.parse(readFileSync(join(bundleDir, OFFLINE_MANIFEST_FILE), "utf8"));
  const artifactPaths = manifest.artifacts.map((artifact) => artifact.path);

  assert.equal(result.ok, true);
  assert.equal(manifest.bundle.externalNetworkRequired, false);
  assert.equal(manifest.security.noExternalCallsInOfflinePath, true);
  assert.equal(manifest.security.directPowerDnsAccess, false);
  assert.equal(manifest.security.directHexDnsPostgresAccess, false);
  assert.equal(manifest.security.zoneFileWrites, false);
  assert.equal(manifest.security.rawDns01ValuesIncluded, false);
  assert.ok(artifactPaths.includes("cmd/hexshield/hexshield.js"));
  assert.ok(artifactPaths.includes("docs/runbooks/OFFLINE_AIRGAP_PACKAGING.md"));
  assert.ok(artifactPaths.includes("package-lock.json"));
  assert.ok(artifactPaths.includes(OFFLINE_CHECKSUMS_FILE));
  assert.ok(artifactPaths.includes(OFFLINE_SBOM_FILE));
  assert.ok(artifactPaths.includes(OFFLINE_METRICS_FILE));
  assert.deepEqual(manifest.sbom.externalDependencies, [
    "@grpc/grpc-js",
    "@grpc/proto-loader",
    "acme-client",
    "pg",
    "protobufjs",
  ]);
  assert.doesNotMatch(JSON.stringify(result), /Authorization:\s*Bearer\s+\S+/i);
  assert.doesNotMatch(JSON.stringify(result), /-----BEGIN [A-Z ]*PRIVATE KEY-----/);
});

test("offline bundle verification passes without external network access", (t) => {
  const bundleDir = mkdtempSync(join(tmpdir(), "hexshield-offline-"));
  t.after(() => rmSync(bundleDir, { force: true, recursive: true }));

  createOfflineBundle({
    sourceRoot: repoRoot,
    bundleDir,
    bundleName: "hexshield-test",
    now: fixedNow,
  });
  const verification = verifyOfflineBundle({ bundleDir, now: fixedNow });

  assert.equal(verification.ok, true);
  assert.equal(verification.security.externalNetworkAccessed, false);
  assert.equal(verification.security.externalNetworkRequired, false);
  assert.equal(verification.security.rawSecretsPrinted, false);
  assert.match(verification.observability.metricsText, /hexshield_offline_bundle_verify_ok/);
  assert.match(verification.observability.metricsText, /hexshield_offline_bundle_external_network_required.+ 0/);
});

test("offline bundle verification detects tampered artifacts safely", (t) => {
  const bundleDir = mkdtempSync(join(tmpdir(), "hexshield-offline-"));
  t.after(() => rmSync(bundleDir, { force: true, recursive: true }));

  createOfflineBundle({
    sourceRoot: repoRoot,
    bundleDir,
    bundleName: "hexshield-test",
    now: fixedNow,
  });
  appendFileSync(join(bundleDir, "README.md"), "\nlocal tamper\n", "utf8");
  const verification = verifyOfflineBundle({ bundleDir, now: fixedNow });

  assert.equal(verification.ok, false);
  assert.equal(verification.issues[0].code, "offline_artifact_checksum_mismatch");
  assert.equal(verification.issues[0].path, "README.md");
  assert.doesNotMatch(JSON.stringify(verification), /Authorization:\s*Bearer\s+\S+/i);
  assert.doesNotMatch(JSON.stringify(verification), /-----BEGIN [A-Z ]*PRIVATE KEY-----/);
});

test("package CLI create, verify, and metrics commands support release engineer smoke flow", (t) => {
  const bundleDir = mkdtempSync(join(tmpdir(), "hexshield-offline-cli-"));
  t.after(() => rmSync(bundleDir, { force: true, recursive: true }));

  const createOutput = execFileSync(process.execPath, [
    cli,
    "package",
    "create",
    "--bundle-dir",
    bundleDir,
    "--source-root",
    repoRoot,
    "--bundle-name",
    "hexshield-cli-test",
    "--json",
  ], { encoding: "utf8" });
  const created = JSON.parse(createOutput);
  assert.equal(created.ok, true);
  assert.equal(created.result.summary.bundle.externalNetworkRequired, false);

  const verifyOutput = execFileSync(process.execPath, [
    cli,
    "package",
    "verify",
    "--bundle-dir",
    bundleDir,
    "--json",
  ], { encoding: "utf8" });
  const verified = JSON.parse(verifyOutput);
  assert.equal(verified.ok, true);
  assert.equal(verified.result.ok, true);

  const metricsOutput = execFileSync(process.execPath, [
    cli,
    "package",
    "metrics",
    "--bundle-dir",
    bundleDir,
    "--format",
    "prometheus",
  ], { encoding: "utf8" });
  assert.match(metricsOutput, /hexshield_offline_bundle_artifacts_total/);
  assert.match(metricsOutput, /hexshield_offline_bundle_verify_ok/);
  assert.doesNotMatch(metricsOutput, /Authorization:\s*Bearer\s+\S+/i);
  assert.doesNotMatch(metricsOutput, /-----BEGIN [A-Z ]*PRIVATE KEY-----/);
});
