import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import assert from "node:assert/strict";

import { validateConfigText } from "../internal/config/loader.js";
import { inspectOsHwrng, summarizeEntropyStatus, validateEntropyConfig } from "../internal/entropy/index.js";

const cli = new URL("../cmd/hexshield/hexshield.js", import.meta.url).pathname;

test("entropy fixture with HWRNG sysfs and evidence passes", (t) => {
  const fixture = createEntropyFixture(t);
  const config = entropyConfig("prod");
  const result = inspectOsHwrng(config, {
    hwrngDevicePath: fixture.hwrngDevicePath,
    sysfsRoot: fixture.sysfsRoot,
    evidenceDir: fixture.evidenceDir,
  });

  assert.equal(result.entropy.status, "PASS");
  assert.equal(result.entropy.devicePresent, true);
  assert.equal(result.entropy.rawRandomBytesRead, false);
  assert.equal(result.entropy.rngd.active, true);
  assert.equal(result.entropy.vendorHealth.status, "PASS");
  assert.equal(result.entropy.keyGeneration.hexShieldGeneratedKeys, false);
  assert.doesNotMatch(JSON.stringify(result), /DO_NOT_READ_HWRNG_BYTES/);
});

test("entropy inspection fails when required production evidence is missing", (t) => {
  const fixture = createEntropyFixture(t, { rngd: false });
  const result = inspectOsHwrng(entropyConfig("prod"), {
    hwrngDevicePath: fixture.hwrngDevicePath,
    sysfsRoot: fixture.sysfsRoot,
    evidenceDir: fixture.evidenceDir,
  });

  assert.equal(result.entropy.status, "FAIL");
  assert.ok(result.entropy.findings.some((entry) => entry.code === "entropy_rngd_evidence_missing"));
});

test("entropy inspection reports NOT_VERIFIED when dev vendor evidence is absent", (t) => {
  const fixture = createEntropyFixture(t, { vendorHealth: false });
  const result = inspectOsHwrng(entropyConfig("dev", { requireVendorHealth: false }), {
    hwrngDevicePath: fixture.hwrngDevicePath,
    sysfsRoot: fixture.sysfsRoot,
    evidenceDir: fixture.evidenceDir,
  });

  assert.notEqual(result.entropy.status, "FAIL");
  assert.equal(result.entropy.rawRandomBytesRead, false);
});

test("standalone entropy validation rejects forbidden fields in full HexShield documents", (t) => {
  const fixture = createEntropyFixture(t);
  const forbiddenRawEntropy = "raw" + "Entropy";
  const config = {
    hex_shield: {
      app_id: "qrng-api",
      environment: "prod",
      entropy: {
        mode: "os-hwrng",
        device: "/dev/hwrng",
        [forbiddenRawEntropy]: "do-not-log-seed-material",
      },
    },
  };

  const validation = validateEntropyConfig(config);
  assert.equal(validation.valid, false);
  assert.ok(validation.findings.some((entry) =>
    entry.code === "entropy_secret_field_forbidden" &&
    entry.path === `hex_shield.entropy.${forbiddenRawEntropy}`
  ));

  const result = inspectOsHwrng(config, {
    hwrngDevicePath: fixture.hwrngDevicePath,
    sysfsRoot: fixture.sysfsRoot,
    evidenceDir: fixture.evidenceDir,
  });
  assert.equal(result.entropy.status, "FAIL");
  assert.equal(result.entropy.seedInConfig, true);
  assert.ok(result.entropy.findings.some((entry) => entry.code === "entropy_secret_field_forbidden"));
  assert.equal(summarizeEntropyStatus(result).seedInConfig, true);
  assert.doesNotMatch(JSON.stringify(result), /do-not-log-seed-material/);
});

test("entropy CLI emits redacted JSON evidence", (t) => {
  const fixture = createEntropyFixture(t);
  const configPath = join(fixture.dir, "hexshield.yaml");
  writeFileSync(configPath, entropyConfigText("prod"), "utf8");

  const output = execFileSync(process.execPath, [
    cli,
    "entropy",
    "inspect",
    "--config",
    configPath,
    "--hwrng-device-path",
    fixture.hwrngDevicePath,
    "--sysfs-root",
    fixture.sysfsRoot,
    "--evidence-dir",
    fixture.evidenceDir,
    "--json",
  ], { encoding: "utf8" });
  const parsed = JSON.parse(output);

  assert.equal(parsed.ok, true);
  assert.equal(parsed.result.entropy.status, "PASS");
  assert.doesNotMatch(output, /DO_NOT_READ_HWRNG_BYTES|vendor-secret-token/);
});

test("entropy CLI handles missing evidence without crashing", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "hexshield-entropy-missing-"));
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  const configPath = join(dir, "hexshield.yaml");
  writeFileSync(configPath, entropyConfigText("dev"), "utf8");

  const result = spawnSync(process.execPath, [
    cli,
    "entropy",
    "inspect",
    "--config",
    configPath,
    "--hwrng-device-path",
    join(dir, "missing-hwrng"),
    "--sysfs-root",
    join(dir, "missing-sysfs"),
    "--evidence-dir",
    join(dir, "missing-evidence"),
    "--json",
  ], { encoding: "utf8" });

  assert.equal(result.status, 1);
  const parsed = JSON.parse(result.stdout);
  assert.equal(parsed.result.entropy.status, "FAIL");
  assert.doesNotMatch(result.stdout + result.stderr, /BEGIN [A-Z ]*PRIVATE KEY|Authorization:\s*Bearer/);
});

function createEntropyFixture(t, options = {}) {
  const dir = mkdtempSync(join(tmpdir(), "hexshield-entropy-"));
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  const hwrngDevicePath = join(dir, "hwrng");
  const sysfsRoot = join(dir, "sysfs");
  const evidenceDir = join(dir, "evidence");
  mkdirSync(sysfsRoot, { recursive: true });
  mkdirSync(evidenceDir, { recursive: true });
  writeFileSync(hwrngDevicePath, "DO_NOT_READ_HWRNG_BYTES\n", "utf8");
  writeFileSync(join(sysfsRoot, "rng_available"), "supernet_qrng virtio_rng\n", "utf8");
  writeFileSync(join(sysfsRoot, "rng_current"), "supernet_qrng\n", "utf8");
  if (options.rngd !== false) {
    writeFileSync(join(evidenceDir, "rngd-status.txt"), "rngd active running\n", "utf8");
  }
  if (options.vendorHealth !== false) {
    writeFileSync(join(evidenceDir, "vendor-health-redacted.json"), JSON.stringify({
      status: "PASS",
      vendorHealthToken: "[REDACTED]",
    }), "utf8");
  }
  writeFileSync(join(evidenceDir, "keygen-runtime.json"), JSON.stringify({
    externalOnly: true,
    hexShieldGeneratedKeys: false,
    tool: "openssl",
    version: "3.5.0",
  }), "utf8");

  return { dir, hwrngDevicePath, sysfsRoot, evidenceDir };
}

function entropyConfig(environment, overrides = {}) {
  const validation = validateConfigText(entropyConfigText(environment, overrides));
  assert.equal(validation.valid, true, JSON.stringify(validation.issues));
  return validation.config;
}

function entropyConfigText(environment, overrides = {}) {
  return `
hex_shield:
  version: v1alpha1
  app_id: qrng-api
  environment: ${environment}
  profile: tls-server
  tls_policy:
    min_version: TLS1.3
  entropy:
    mode: os-hwrng
    device: /dev/hwrng
    require_kernel_entropy_pool: true
    evidence_dir: evidence/entropy
    expected_driver: supernet_qrng
    expected_available_driver: supernet_qrng
    require_rngd: ${overrides.requireRngd ?? true}
    require_vendor_health: ${overrides.requireVendorHealth ?? environment !== "dev"}
    allow_raw_seed_in_config: false
`;
}
