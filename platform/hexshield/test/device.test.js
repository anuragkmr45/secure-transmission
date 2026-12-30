import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  createDeviceEnrollmentPlan,
  createDeviceRevocationRecord,
  evaluateDeviceAccess,
  normalizeDeviceIdentity,
} from "../internal/devices/onboarding.js";

const cli = new URL("../cmd/hexshield/hexshield.js", import.meta.url).pathname;
const validConfig = new URL("../examples/config/hexshield.prod-mtls.yaml", import.meta.url).pathname;

test("device identity maps to x509 subject, SANs, and authorization claims", () => {
  const identity = normalizeDeviceIdentity({
    deviceId: "player-001",
    fleet: "lobby",
    site: "hq",
    dnsZone: "prod.infra.local",
  });

  assert.equal(identity.x509Subject, "CN=device:hq:lobby:player-001");
  assert.deepEqual(identity.san.dns, ["player-001.lobby.devices.prod.infra.local"]);
  assert.deepEqual(identity.san.uri, ["spiffe://hexshield.local/device/hq/lobby/player-001"]);
  assert.equal(identity.authorizationClaims.subjectId, "device:hq:lobby:player-001");
  assert.equal(identity.authorizationClaims.role, "device");
});

test("device enrollment plan never emits private key material or performs live issuance", () => {
  const plan = createDeviceEnrollmentPlan({
    deviceId: "player-001",
    fleet: "lobby",
    site: "hq",
    dnsZone: "prod.infra.local",
    configRef: "examples/config/hexshield.prod-mtls.yaml",
    hexShieldConfig: {
      ca: { provider: "step-ca" },
      dns: { provider: "hexdns" },
    },
  });
  const output = JSON.stringify(plan);

  assert.equal(plan.mode, "device-onboarding-plan");
  assert.equal(plan.materialPlan.uniquePrivateMaterialRequired, true);
  assert.equal(plan.materialPlan.privateMaterialGeneratedByHexShield, false);
  assert.equal(plan.materialPlan.privateMaterialEmittedByHexShield, false);
  assert.equal(plan.security.liveCaCallPerformed, false);
  assert.equal(plan.security.liveDnsCallPerformed, false);
  assert.equal(plan.security.directPowerDnsAccess, false);
  assert.equal(plan.security.directHexDnsPostgresAccess, false);
  assert.equal(plan.security.zoneFileWrite, false);
  assert.doesNotMatch(output, /-----BEGIN [A-Z ]*PRIVATE KEY-----/);
  assert.doesNotMatch(output, /Authorization:\s*Bearer/i);
});

test("device revocation blocks one compromised device without broad rotation", () => {
  const record = createDeviceRevocationRecord({
    deviceId: "player-001",
    fleet: "lobby",
    site: "hq",
    dnsZone: "prod.infra.local",
    reason: "incident-response",
    addedAt: "2026-06-19T00:00:00.000Z",
  });
  const blocked = evaluateDeviceAccess({
    deviceId: "player-001",
    fleet: "lobby",
    site: "hq",
    dnsZone: "prod.infra.local",
    denylist: [record],
  });
  const allowed = evaluateDeviceAccess({
    deviceId: "player-002",
    fleet: "lobby",
    site: "hq",
    dnsZone: "prod.infra.local",
    denylist: [record],
  });

  assert.equal(record.security.broadRotationRequired, false);
  assert.equal(blocked.blocked, true);
  assert.equal(blocked.security.broadRotationRequired, false);
  assert.equal(blocked.issues[0].code, "device_denylisted");
  assert.equal(allowed.blocked, false);
});

test("device CLI enroll emits a redacted operator plan", () => {
  const output = execFileSync(process.execPath, [
    cli,
    "device",
    "enroll",
    "--config",
    validConfig,
    "--device-id",
    "player-001",
    "--fleet",
    "lobby",
    "--site",
    "hq",
    "--dns-zone",
    "prod.infra.local",
    "--json",
  ], { encoding: "utf8" });
  const body = JSON.parse(output);

  assert.equal(body.ok, true);
  assert.equal(body.command, "device enroll");
  assert.equal(body.result.identity.x509Subject, "CN=device:hq:lobby:player-001");
  assert.equal(body.result.security.liveCaCallPerformed, false);
  assert.equal(body.result.security.liveDnsCallPerformed, false);
  assert.doesNotMatch(output, /-----BEGIN [A-Z ]*PRIVATE KEY-----/);
  assert.doesNotMatch(output, /Bearer\s+eyJ/i);
});

test("device CLI revoke and check support targeted denylist workflow", () => {
  const dir = mkdtempSync(join(tmpdir(), "hexshield-device-"));
  const denylistFile = join(dir, "device-denylist.json");

  try {
    const revokeOutput = execFileSync(process.execPath, [
      cli,
      "device",
      "revoke",
      "--device-id",
      "player-001",
      "--fleet",
      "lobby",
      "--site",
      "hq",
      "--dns-zone",
      "prod.infra.local",
      "--reason",
      "incident-response",
      "--added-at",
      "2026-06-19T00:00:00.000Z",
      "--denylist-file",
      denylistFile,
      "--json",
    ], { encoding: "utf8" });
    const revokeBody = JSON.parse(revokeOutput);
    const denylistBody = JSON.parse(readFileSync(denylistFile, "utf8"));

    assert.equal(revokeBody.ok, true);
    assert.equal(revokeBody.result.security.targetedDeviceOnly, true);
    assert.equal(denylistBody.entries.length, 1);

    const blocked = spawnSync(process.execPath, [
      cli,
      "device",
      "check",
      "--device-id",
      "player-001",
      "--fleet",
      "lobby",
      "--site",
      "hq",
      "--dns-zone",
      "prod.infra.local",
      "--denylist-file",
      denylistFile,
      "--json",
    ], { encoding: "utf8" });
    const allowed = spawnSync(process.execPath, [
      cli,
      "device",
      "check",
      "--device-id",
      "player-002",
      "--fleet",
      "lobby",
      "--site",
      "hq",
      "--dns-zone",
      "prod.infra.local",
      "--denylist-file",
      denylistFile,
      "--json",
    ], { encoding: "utf8" });

    assert.equal(blocked.status, 1);
    assert.equal(JSON.parse(blocked.stdout).result.blocked, true);
    assert.equal(allowed.status, 0);
    assert.equal(JSON.parse(allowed.stdout).result.blocked, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("device CLI rejects raw key material flags", () => {
  const result = spawnSync(process.execPath, [
    cli,
    "device",
    "enroll",
    "--config",
    validConfig,
    "--device-id",
    "player-001",
    "--fleet",
    "lobby",
    "--site",
    "hq",
    "--dns-zone",
    "prod.infra.local",
    "--private-key",
    "do-not-pass-key-material",
  ], { encoding: "utf8" });

  assert.equal(result.status, 2);
  assert.match(result.stderr, /not accepted/);
  assert.doesNotMatch(result.stderr, /do-not-pass-key-material/);
});
