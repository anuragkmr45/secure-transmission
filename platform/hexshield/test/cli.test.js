import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import assert from "node:assert/strict";

const cli = new URL("../cmd/hexshield/hexshield.js", import.meta.url).pathname;
const validConfig = new URL("../examples/config/hexshield.prod-mtls.yaml", import.meta.url).pathname;
const invalidHttpConfig = new URL("../examples/config/hexshield.prod-unsafe-http.yaml", import.meta.url).pathname;

function runHexshield(args) {
  return execFileSync(process.execPath, [cli, ...args], {
    encoding: "utf8",
  });
}

function assertNoSensitiveOutput(value) {
  assert.doesNotMatch(value, /Authorization:\s*Bearer\s+\S+/i);
  assert.doesNotMatch(value, /-----BEGIN [A-Z ]*PRIVATE KEY-----/);
  assert.doesNotMatch(
    value,
    new RegExp([
      "raw-acme-" + "dns01-value",
      "dry-run-" + "dns01-txt-value",
      "dry-run-" + "challenge-token",
    ].join("|"), "i"),
  );
  assert.doesNotMatch(value, /\b(seed|randomSeed|rawEntropy|entropyBytes|qrngBytes|keyMaterial)\s*[:=]\s*\S+/i);
}

test("root help lists safe command skeletons", () => {
  const output = runHexshield(["--help"]);

  assert.match(output, /HexShield hexshield CLI/);
  assert.match(output, /setup\s+Create hexshield.yaml with guided safe defaults/);
  assert.match(output, /doctor\s+Run a friendly local health check/);
  assert.match(output, /check\s+Alias for doctor/);
  assert.match(output, /validate\s+Validate hexshield.yaml policy and schema/);
  assert.match(output, /render\s+Render proxy and sidecar configurations/);
  assert.match(output, /native\s+Generate native protocol TLS helper configs/);
  assert.match(output, /package\s+Create and verify offline air-gap bundles/);
  assert.match(output, /dns\s+Run HexDNS DNS-01 and application-record diagnostics/);
  assert.match(output, /cert --help/);
  assert.match(output, /audit\s+Run security audit checks and CI gates/);
  assert.match(output, /device\s+Plan device enrollment and targeted revocation/);
  assert.match(output, /entropy\s+Inspect QRNG OS-HWRNG entropy evidence/);
  assert.doesNotMatch(output, /Authorization:\s*Bearer\s+\S+/i);
  assert.doesNotMatch(output, /-----BEGIN [A-Z ]*PRIVATE KEY-----/);
});

test("version prints S17C version", () => {
  assert.equal(runHexshield(["version"]), "hexshield 0.17.2-s17c\n");
});

test("command group help is available without invoking product logic", () => {
  for (const command of ["setup", "doctor", "check", "validate", "render", "native", "package", "dns", "cert", "audit", "device", "entropy"]) {
    const output = runHexshield([command, "--help"]);
    assert.match(output, new RegExp(`hexshield ${command === "check" ? "doctor|check" : command}`));
  }
});

test("setup --yes creates a valid safe starter config", () => {
  const dir = mkdtempSync(join(tmpdir(), "hexshield-setup-"));
  try {
    const configPath = join(dir, "hexshield.yaml");
    const result = spawnSync(process.execPath, [
      cli,
      "setup",
      "--yes",
      "--output",
      configPath,
      "--app-id",
      "doctor-dev",
      "--render-target",
      "nginx",
    ], { encoding: "utf8" });
    const configText = readFileSync(configPath, "utf8");

    assert.equal(result.status, 0);
    assert.match(result.stdout, /created hexshield config/);
    assert.match(runHexshield(["validate", "--config", configPath]), /valid hexshield config: doctor-dev/);
    assert.match(configText, /render_target: nginx/);
    assertNoSensitiveOutput(`${result.stdout}\n${result.stderr}\n${configText}`);
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
});

test("setup refuses to overwrite an existing config without --force", () => {
  const dir = mkdtempSync(join(tmpdir(), "hexshield-setup-overwrite-"));
  try {
    const configPath = join(dir, "hexshield.yaml");
    writeFileSync(configPath, "existing\n", "utf8");
    const result = spawnSync(process.execPath, [
      cli,
      "setup",
      "--yes",
      "--output",
      configPath,
    ], { encoding: "utf8" });

    assert.equal(result.status, 2);
    assert.match(result.stderr, /already exists/);
    assert.equal(readFileSync(configPath, "utf8"), "existing\n");
    assertNoSensitiveOutput(`${result.stdout}\n${result.stderr}`);
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
});

test("doctor passes on a safe dev config and check is an alias", () => {
  const dir = mkdtempSync(join(tmpdir(), "hexshield-doctor-"));
  try {
    const configPath = join(dir, "hexshield.yaml");
    spawnSync(process.execPath, [
      cli,
      "setup",
      "--yes",
      "--output",
      configPath,
      "--app-id",
      "doctor-dev",
    ], { encoding: "utf8" });

    const doctor = spawnSync(process.execPath, [cli, "doctor", "--config", configPath], {
      encoding: "utf8",
    });
    const check = spawnSync(process.execPath, [cli, "check", "--config", configPath], {
      encoding: "utf8",
    });

    assert.equal(doctor.status, 0);
    assert.equal(check.status, 0);
    assert.match(doctor.stdout, /HexShield doctor: PASS/);
    assert.match(check.stdout, /HexShield check: PASS/);
    assert.match(doctor.stdout, /Config: PASS/);
    assert.match(doctor.stdout, /Security audit: PASS/);
    assertNoSensitiveOutput(`${doctor.stdout}\n${doctor.stderr}\n${check.stdout}\n${check.stderr}`);
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
});

test("doctor fails unsafe production HTTP with redacted actionable output", () => {
  const result = spawnSync(process.execPath, [cli, "doctor", "--config", invalidHttpConfig], {
    encoding: "utf8",
  });

  assert.equal(result.status, 1);
  assert.match(result.stdout, /HexShield doctor: FAIL/);
  assert.match(result.stdout, /Config: FAIL/);
  assert.match(result.stdout, /plain HTTP is forbidden/);
  assert.doesNotMatch(result.stdout, /http:\/\/service\.prod\.infra\.local/);
  assertNoSensitiveOutput(`${result.stdout}\n${result.stderr}`);
});

test("doctor --json emits parseable redacted evidence", () => {
  const result = spawnSync(process.execPath, [cli, "doctor", "--config", invalidHttpConfig, "--json"], {
    encoding: "utf8",
  });
  const body = JSON.parse(result.stdout);

  assert.equal(result.status, 1);
  assert.equal(body.ok, false);
  assert.equal(body.command, "doctor");
  assert.equal(body.security.liveDnsCalls, false);
  assert.equal(body.security.liveCaCalls, false);
  assert.equal(body.security.nonlocalRuntimeProbe, false);
  assertNoSensitiveOutput(`${result.stdout}\n${result.stderr}`);
});

test("render reads target from config metadata when omitted", () => {
  const dir = mkdtempSync(join(tmpdir(), "hexshield-render-metadata-"));
  try {
    const configPath = join(dir, "hexshield.yaml");
    spawnSync(process.execPath, [
      cli,
      "setup",
      "--yes",
      "--output",
      configPath,
      "--app-id",
      "render-dev",
      "--environment",
      "prod",
      "--profile",
      "mtls-service",
      "--cert-file",
      "/etc/hexshield/certs/render-dev.crt",
      "--key-file",
      "/etc/hexshield/private/render-dev.key",
      "--ca-file",
      "/etc/hexshield/trust/root.pem",
      "--render-target",
      "nginx",
    ], { encoding: "utf8" });
    const result = spawnSync(process.execPath, [cli, "render", "--config", configPath], {
      encoding: "utf8",
    });

    assert.equal(result.status, 0);
    assert.match(result.stdout, /Generated by HexShield S11 proxy renderer/);
    assert.match(result.stdout, /ssl_protocols TLSv1.3/);
    assertNoSensitiveOutput(`${result.stdout}\n${result.stderr}`);
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
});

test("validate accepts a production mTLS config", () => {
  const output = runHexshield(["validate", "--config", validConfig]);

  assert.match(output, /valid hexshield config: signage-api \(prod, mtls-service\)/);
  assert.doesNotMatch(output, /token|private key|ACME TXT/i);
});

test("validate rejects unsafe production HTTP with redacted actionable output", () => {
  const result = spawnSync(process.execPath, [cli, "validate", "--config", invalidHttpConfig], {
    encoding: "utf8",
  });

  assert.equal(result.status, 1);
  assert.match(result.stderr, /invalid hexshield config/);
  assert.match(result.stderr, /plain HTTP is forbidden/);
  assert.doesNotMatch(result.stderr, /http:\/\/service\.prod\.infra\.local/);
});
