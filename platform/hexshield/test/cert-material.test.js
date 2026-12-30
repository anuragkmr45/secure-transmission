import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  calculateRenewalMetadata,
  evaluateRevocationStatus,
  inspectCertificateMaterial,
} from "../internal/certs/material.js";

const cli = new URL("../cmd/hexshield/hexshield.js", import.meta.url).pathname;

test("certificate material inspection accepts safe key permissions and redacts key path", () => {
  withMaterialFixture({ keyMode: 0o600 }, (fixture) => {
    const result = inspectCertificateMaterial({
      certificateFile: fixture.certificateFile,
      privateKeyFile: fixture.privateKeyFile,
      trustBundleFile: fixture.trustBundleFile,
      identity: "service:signage-api.prod.infra.local",
      notBefore: "2026-01-01T00:00:00.000Z",
      notAfter: "2026-04-01T00:00:00.000Z",
      now: "2026-02-01T00:00:00.000Z",
    });

    assert.equal(result.ok, true);
    assert.equal(result.files.keyStatus.safe, true);
    assert.equal(result.files.keyStatus.materialRead, false);
    assert.equal(result.files.keyStatus.path, "[REDACTED]");
    assert.equal(result.files.trustBundle.safe, true);
    assert.equal(result.renewal.health, "healthy");
    assert.equal(result.security.privateKeyMaterialRead, false);
    assertNoKeyLeakage(JSON.stringify(result), fixture);
  });
});

test("certificate material inspection rejects group or world readable key files", () => {
  withMaterialFixture({ keyMode: 0o644 }, (fixture) => {
    const result = inspectCertificateMaterial({
      certificateFile: fixture.certificateFile,
      privateKeyFile: fixture.privateKeyFile,
      trustBundleFile: fixture.trustBundleFile,
      identity: "service:signage-api.prod.infra.local",
      notBefore: "2026-01-01T00:00:00.000Z",
      notAfter: "2026-04-01T00:00:00.000Z",
      now: "2026-02-01T00:00:00.000Z",
    });

    assert.equal(result.ok, false);
    assert.equal(result.files.keyStatus.safe, false);
    assert.equal(result.files.keyStatus.groupOrWorldReadable, true);
    assert.ok(result.issues.some((issue) => issue.code === "certificate_private_key_group_or_world_readable"));
    assertNoKeyLeakage(JSON.stringify(result), fixture);
  });
});

test("certificate material inspection rejects symlinked material paths", () => {
  withMaterialFixture({ keyMode: 0o600 }, (fixture) => {
    const linkedKey = join(fixture.dir, "linked.key");
    const linkedCert = join(fixture.dir, "linked.crt");
    symlinkSync(fixture.privateKeyFile, linkedKey);
    symlinkSync(fixture.certificateFile, linkedCert);

    const keyResult = inspectCertificateMaterial({
      certificateFile: fixture.certificateFile,
      privateKeyFile: linkedKey,
      trustBundleFile: fixture.trustBundleFile,
      identity: "service:signage-api.prod.infra.local",
      notBefore: "2026-01-01T00:00:00.000Z",
      notAfter: "2026-04-01T00:00:00.000Z",
      now: "2026-02-01T00:00:00.000Z",
    });
    assert.equal(keyResult.ok, false);
    assert.equal(keyResult.files.keyStatus.symbolicLink, true);
    assert.ok(keyResult.issues.some((issue) => issue.code === "certificate_material_symlink_forbidden"));
    assertNoKeyLeakage(JSON.stringify(keyResult), fixture);

    const certResult = inspectCertificateMaterial({
      certificateFile: linkedCert,
      privateKeyFile: fixture.privateKeyFile,
      trustBundleFile: fixture.trustBundleFile,
      identity: "service:signage-api.prod.infra.local",
      notBefore: "2026-01-01T00:00:00.000Z",
      notAfter: "2026-04-01T00:00:00.000Z",
      now: "2026-02-01T00:00:00.000Z",
    });
    assert.equal(certResult.ok, false);
    assert.equal(certResult.files.certificate.symbolicLink, true);
    assert.ok(certResult.issues.some((issue) => issue.code === "certificate_material_symlink_forbidden"));
    assertNoKeyLeakage(JSON.stringify(certResult), fixture);
  });
});

test("certificate material inspection can require the expected private-key owner", () => {
  if (typeof process.getuid !== "function") {
    return;
  }
  withMaterialFixture({ keyMode: 0o600 }, (fixture) => {
    const result = inspectCertificateMaterial({
      certificateFile: fixture.certificateFile,
      privateKeyFile: fixture.privateKeyFile,
      trustBundleFile: fixture.trustBundleFile,
      identity: "service:signage-api.prod.infra.local",
      notBefore: "2026-01-01T00:00:00.000Z",
      notAfter: "2026-04-01T00:00:00.000Z",
      now: "2026-02-01T00:00:00.000Z",
      expectedPrivateKeyOwnerUid: process.getuid() + 1,
    });

    assert.equal(result.ok, false);
    assert.equal(result.files.keyStatus.ownerUidValid, false);
    assert.ok(result.issues.some((issue) => issue.code === "certificate_private_key_owner_invalid"));
    assertNoKeyLeakage(JSON.stringify(result), fixture);
  });
});

test("renewal metadata reports expired and near-expiry health", () => {
  const expired = calculateRenewalMetadata({
    notBefore: "2026-01-01T00:00:00.000Z",
    notAfter: "2026-02-01T00:00:00.000Z",
    now: "2026-02-02T00:00:00.000Z",
  });
  assert.equal(expired.health, "expired");
  assert.equal(expired.expired, true);
  assert.equal(expired.shouldRenew, true);

  const nearExpiry = calculateRenewalMetadata({
    notBefore: "2026-01-01T00:00:00.000Z",
    notAfter: "2026-01-31T00:00:00.000Z",
    now: "2026-01-29T00:00:00.000Z",
    renewAtLifetimePercent: 99,
    renewBeforeDays: 1,
    nearExpiryDays: 3,
  });
  assert.equal(nearExpiry.health, "near_expiry");
  assert.equal(nearExpiry.expired, false);
  assert.equal(nearExpiry.shouldRenew, true);
});

test("denylist status blocks a targeted identity without requiring global rotation", () => {
  const result = evaluateRevocationStatus({
    identity: "device:player-17.prod.infra.local",
    serialNumber: "01:02:03:04",
    fingerprint: "AA:BB:CC:DD",
    denylist: [
      {
        type: "identity",
        value: "device:player-17.prod.infra.local",
        reason: "incident-response",
        addedAt: "2026-06-19T00:00:00.000Z",
      },
    ],
  });

  assert.equal(result.blocked, true);
  assert.equal(result.broadRotationRequired, false);
  assert.equal(result.matched.type, "identity");
  assert.equal(result.matched.reason, "incident-response");
  assert.notEqual(result.matched.valueHash, "device:player-17.prod.infra.local");
});

test("operator can inspect certificate material through CLI with redacted JSON", () => {
  withMaterialFixture({ keyMode: 0o600 }, (fixture) => {
    const output = execFileSync(process.execPath, [
      cli,
      "cert",
      "inspect",
      "--cert-file",
      fixture.certificateFile,
      "--key-file",
      fixture.privateKeyFile,
      "--trust-bundle",
      fixture.trustBundleFile,
      "--identity",
      "service:signage-api.prod.infra.local",
      "--not-before",
      "2026-01-01T00:00:00.000Z",
      "--not-after",
      "2026-04-01T00:00:00.000Z",
      "--now",
      "2026-02-01T00:00:00.000Z",
      "--json",
    ], { encoding: "utf8" });

    const body = JSON.parse(output);
    assert.equal(body.ok, true);
    assert.equal(body.command, "cert inspect");
    assert.equal(body.result.files.keyStatus.path, "[REDACTED]");
    assert.equal(body.result.files.keyStatus.materialRead, false);
    assert.equal(body.result.renewal.health, "healthy");
    assertNoKeyLeakage(output, fixture);
  });
});

test("cert inspect returns a redacted failure for unsafe key permissions", () => {
  withMaterialFixture({ keyMode: 0o644 }, (fixture) => {
    const result = spawnSync(process.execPath, [
      cli,
      "cert",
      "inspect",
      "--cert-file",
      fixture.certificateFile,
      "--key-file",
      fixture.privateKeyFile,
      "--trust-bundle",
      fixture.trustBundleFile,
      "--identity",
      "service:signage-api.prod.infra.local",
      "--not-before",
      "2026-01-01T00:00:00.000Z",
      "--not-after",
      "2026-04-01T00:00:00.000Z",
      "--now",
      "2026-02-01T00:00:00.000Z",
      "--json",
    ], { encoding: "utf8" });

    assert.equal(result.status, 1);
    const body = JSON.parse(result.stdout);
    assert.equal(body.ok, false);
    assert.ok(body.result.issues.some((issue) => issue.code === "certificate_private_key_group_or_world_readable"));
    assertNoKeyLeakage(`${result.stdout}\n${result.stderr}`, fixture);
  });
});

function withMaterialFixture(options, callback) {
  const dir = mkdtempSync(join(tmpdir(), "hexshield-cert-material-"));
	  const fixture = {
	    dir,
	    certificateFile: join(dir, "service.crt"),
	    privateKeyFile: join(dir, "service.key"),
	    trustBundleFile: join(dir, "ca-bundle.pem"),
	    keyFixtureText: "placeholder-key-material-for-permission-tests",
	  };

  try {
    writeFileSync(fixture.certificateFile, "placeholder-certificate-material\n", "utf8");
	    writeFileSync(fixture.privateKeyFile, `${fixture.keyFixtureText}\n`, "utf8");
    writeFileSync(fixture.trustBundleFile, "placeholder-trust-bundle-material\n", "utf8");
    chmodSync(fixture.certificateFile, 0o644);
    chmodSync(fixture.privateKeyFile, options.keyMode);
    chmodSync(fixture.trustBundleFile, 0o644);
    callback(fixture);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function assertNoKeyLeakage(output, fixture) {
  assert.doesNotMatch(output, new RegExp(escapeRegExp(fixture.privateKeyFile)));
  assert.doesNotMatch(output, new RegExp(escapeRegExp(fixture.keyFixtureText)));
  assert.doesNotMatch(output, /BEGIN [A-Z ]*PRIVATE KEY/);
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
