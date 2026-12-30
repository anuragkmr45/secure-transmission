import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  HEXDNS_APPLICATION_RECORD_CAPABILITIES_PATH,
  HEXDNS_DNS01_CAPABILITIES_PATH,
  HexDnsCredentialSetupError,
  hexdnsCredentialStatus,
  saveHexDnsCredential,
  validateHexDnsCredentialSetup,
} from "../internal/integrations/hexdns/credential-setup.js";

test("HexDNS credential setup writes only configured owner-only token files", () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "hexshield-hexdns-credentials-"));
  try {
    const dns01TokenFile = path.join(tempDir, "dns01-token");
    const appTokenFile = path.join(tempDir, "application-token");
    const env = {
      HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE: dns01TokenFile,
      HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE: appTokenFile,
    };

    const dns01 = saveHexDnsCredential({
      kind: "dns01",
      token: "fixture-dns01-credential-value",
    }, { env });
    const applicationRecords = saveHexDnsCredential({
      kind: "application-records",
      token: "fixture-application-credential-value",
    }, { env });

    assert.equal(dns01.ok, true);
    assert.equal(applicationRecords.ok, true);
    assert.equal(dns01.rawTokenReturned, false);
    assert.equal(applicationRecords.rawTokenReturned, false);
    assert.equal(fs.statSync(dns01TokenFile).mode & 0o777, 0o600);
    assert.equal(fs.statSync(appTokenFile).mode & 0o777, 0o600);
    assert.doesNotMatch(JSON.stringify({ dns01, applicationRecords }), /fixture-/);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test("HexDNS credential setup fails closed for missing paths, symlinks, and weak modes", () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "hexshield-hexdns-credentials-"));
  try {
    assert.throws(
      () => saveHexDnsCredential({ kind: "dns01", token: "fixture-dns01-credential-value" }, { env: {} }),
      (error) => error instanceof HexDnsCredentialSetupError && error.code === "hexdns_token_file_path_missing",
    );

    const realTarget = path.join(tempDir, "real-token");
    const symlinkTarget = path.join(tempDir, "linked-token");
    fs.writeFileSync(realTarget, "existing\n", { mode: 0o600 });
    fs.symlinkSync(realTarget, symlinkTarget);
    assert.throws(
      () => saveHexDnsCredential({
        kind: "dns01",
        token: "fixture-dns01-credential-value",
      }, { env: { HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE: symlinkTarget } }),
      (error) => error instanceof HexDnsCredentialSetupError && error.code === "hexdns_token_file_symlink_rejected",
    );

    const weakModeTarget = path.join(tempDir, "weak-token");
    fs.writeFileSync(weakModeTarget, "existing\n", { mode: 0o600 });
    fs.chmodSync(weakModeTarget, 0o644);
    assert.throws(
      () => saveHexDnsCredential({
        kind: "application-records",
        token: "fixture-application-credential-value",
      }, { env: { HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE: weakModeTarget } }),
      (error) => error instanceof HexDnsCredentialSetupError && error.code === "hexdns_token_file_mode_rejected",
    );
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test("HexDNS credential status is redacted and reports readiness without paths", () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "hexshield-hexdns-credentials-"));
  try {
    const dns01TokenFile = path.join(tempDir, "dns01-token");
    fs.writeFileSync(dns01TokenFile, "fixture-dns01-credential-value\n", { mode: 0o600 });
    const status = hexdnsCredentialStatus({
      HEXSHIELD_HEXDNS_DNS01_MANAGER_URL: "http://hexdns.test:5173",
      HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE: dns01TokenFile,
    });

    assert.equal(status.dns01.managerUrlConfigured, true);
    assert.equal(status.dns01.tokenFileConfigured, true);
    assert.equal(status.dns01.tokenPresent, true);
    assert.equal(status.dns01.ownerOnlyMode, true);
    assert.doesNotMatch(JSON.stringify(status), /fixture-|hexdns-credentials-|dns01-token/);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test("HexDNS credential validation calls Manager capability APIs only", async () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "hexshield-hexdns-credentials-"));
  try {
    const dns01TokenFile = path.join(tempDir, "dns01-token");
    const appTokenFile = path.join(tempDir, "application-token");
    fs.writeFileSync(dns01TokenFile, "fixture-dns01-credential-value\n", { mode: 0o600 });
    fs.writeFileSync(appTokenFile, "fixture-application-credential-value\n", { mode: 0o600 });
    const calls = [];
    const fetchImpl = async (url, options) => {
      const parsed = new URL(url);
      calls.push({
        method: options.method,
        path: `${parsed.pathname}${parsed.search}`,
        host: parsed.host,
        hasAuthorization: typeof options.headers.authorization === "string",
      });
      return new Response(JSON.stringify({
        product: "HexDNS",
        data: { product: "HexDNS" },
        requestId: "manager-request-fixture",
      }), {
        status: 200,
        headers: {
          "content-type": "application/json",
          "x-request-id": "manager-request-fixture",
        },
      });
    };

    const result = await validateHexDnsCredentialSetup({
      env: {
        HEXSHIELD_HEXDNS_DNS01_MANAGER_URL: "http://hexdns.test:5173",
        HEXSHIELD_HEXDNS_DNS01_ALLOW_HTTP: "true",
        HEXSHIELD_HEXDNS_DNS01_ZONE: "hexmon.internal.",
        HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE: dns01TokenFile,
        HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL: "http://hexdns.test:5173",
        HEXSHIELD_HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP: "true",
        HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE: appTokenFile,
      },
      fetchImpl,
    });

    assert.equal(result.ok, true);
    assert.equal(result.managerOnly, true);
    assert.equal(result.directPowerDnsAccess, false);
    assert.equal(result.directHexDnsDatabaseAccess, false);
    assert.equal(result.zoneFileAccess, false);
    assert.deepEqual(calls.map((call) => call.method), ["GET", "GET"]);
    assert.equal(calls[0].path, `${HEXDNS_DNS01_CAPABILITIES_PATH}?zone=hexmon.internal.`);
    assert.equal(calls[1].path, HEXDNS_APPLICATION_RECORD_CAPABILITIES_PATH);
    assert.equal(calls.every((call) => call.host === "hexdns.test:5173"), true);
    assert.equal(calls.every((call) => call.hasAuthorization), true);
    assert.doesNotMatch(JSON.stringify({ result, calls }), /fixture-dns01|fixture-application/i);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});
