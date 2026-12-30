import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  createMockStepCaAcmeClient,
  runStepCaDns01DryRun,
  STEP_CA_DNS01_DRY_RUN_MODE,
  StepCaDns01DryRunError,
} from "../internal/ca/stepca/dry-run.js";
import { validateConfigText } from "../internal/config/loader.js";
import { createMockDnsProvider } from "../internal/dns/provider.js";

const cli = new URL("../cmd/hexshield/hexshield.js", import.meta.url).pathname;
const validConfigPath = new URL("../examples/config/hexshield.prod-mtls.yaml", import.meta.url).pathname;
const validProdConfig = readFileSync(validConfigPath, "utf8");

test("step-ca DNS-01 dry-run orchestrates order, DNS, validation, and cleanup", async () => {
  const rawMaterial = sensitiveFixture();
  const dnsProvider = createMockDnsProvider({ name: "mock-hexdns-dns01" });

  const result = await runStepCaDns01DryRun({
    hexShieldConfig: validHexShieldDocument(),
    dnsProvider,
    acmeClient: createMockStepCaAcmeClient({
      challengeToken: rawMaterial.token,
      challengeValue: rawMaterial.value,
    }),
    fqdn: "signage-api.prod.infra.local",
    zone: "prod.infra.local",
    ttlSeconds: 60,
    timeoutSeconds: 120,
  });

  assert.equal(result.ok, true);
  assert.equal(result.mode, STEP_CA_DNS01_DRY_RUN_MODE);
  assert.equal(result.provider, "step-ca");
  assert.equal(result.dnsProvider, "mock-hexdns-dns01");
  assert.equal(result.certificateIssued, false);
  assert.equal(result.issuanceAttempted, false);
  assert.equal(result.liveAcmeRequest, false);
  assert.equal(result.cleanup.attempted, true);
  assert.equal(result.cleanup.ok, true);
  assert.deepEqual(dnsProvider.snapshot(), []);
  assertStepNames(result, [
    "ca_capabilities",
    "dns_capabilities",
    "acme_order",
    "acme_dns01_challenge",
    "dns_present",
    "dns_check",
    "acme_validate",
    "acme_finalize",
    "dns_cleanup",
  ]);
  assertNoSensitiveMaterial(JSON.stringify(result), rawMaterial);
});

test("step-ca DNS-01 dry-run performs cleanup after validation failure", async () => {
  const rawMaterial = sensitiveFixture();
  const dnsProvider = createMockDnsProvider({ name: "mock-hexdns-dns01" });

  await assert.rejects(
    () => runStepCaDns01DryRun({
      hexShieldConfig: validHexShieldDocument(),
      dnsProvider,
      acmeClient: createMockStepCaAcmeClient({
        challengeToken: rawMaterial.token,
        challengeValue: rawMaterial.value,
        failValidation: true,
      }),
      fqdn: "signage-api.prod.infra.local",
      zone: "prod.infra.local",
    }),
    (error) => {
      assert.ok(error instanceof StepCaDns01DryRunError);
      const body = error.toJSON();
      assert.equal(body.code, "stepca_mock_validation_failed");
      assert.equal(body.details.cleanup.attempted, true);
      assert.equal(body.details.cleanup.ok, true);
      assertStepNames(body.details.steps, ["dns_cleanup"]);
      assertNoSensitiveMaterial(JSON.stringify(body), rawMaterial);
      return true;
    },
  );

  assert.deepEqual(dnsProvider.snapshot(), []);
});

test("step-ca DNS-01 dry-run treats failed propagation as retryable and cleans up", async () => {
  const rawMaterial = sensitiveFixture();
  const dnsProvider = createMockDnsProvider({ name: "mock-hexdns-dns01" });
  const originalCheck = dnsProvider.check;
  dnsProvider.check = async (request) => {
    const result = await originalCheck(request);
    return {
      ...result,
      propagated: false,
    };
  };

  await assert.rejects(
    () => runStepCaDns01DryRun({
      hexShieldConfig: validHexShieldDocument(),
      dnsProvider,
      acmeClient: createMockStepCaAcmeClient({
        challengeToken: rawMaterial.token,
        challengeValue: rawMaterial.value,
      }),
      fqdn: "signage-api.prod.infra.local",
      zone: "prod.infra.local",
    }),
    (error) => {
      const body = error.toJSON();
      assert.equal(body.code, "stepca_dns01_dry_run_not_propagated");
      assert.equal(body.retryable, true);
      assert.equal(body.details.cleanup.ok, true);
      assertNoSensitiveMaterial(JSON.stringify(body), rawMaterial);
      return true;
    },
  );

  assert.deepEqual(dnsProvider.snapshot(), []);
});

test("step-ca DNS-01 dry-run rejects challenge names outside the requested zone", async () => {
  await assert.rejects(
    () => runStepCaDns01DryRun({
      hexShieldConfig: validHexShieldDocument(),
      dnsProvider: createMockDnsProvider({ name: "mock-hexdns-dns01" }),
      fqdn: "signage-api.prod.infra.local",
      zone: "other.infra.local",
    }),
    (error) => {
      const body = error.toJSON();
      assert.equal(body.code, "stepca_dns01_dry_run_request_invalid");
      assert.equal(body.details.phase, "validate_request");
      assert.match(JSON.stringify(body), /challenge_fqdn_outside_zone/);
      return true;
    },
  );
});

test("operator can run cert dry-run through CLI with redacted evidence", () => {
  const result = spawnSync(process.execPath, [
    cli,
    "cert",
    "dry-run",
    "--config",
    validConfigPath,
    "--zone",
    "prod.infra.local",
    "--fqdn",
    "signage-api.prod.infra.local",
    "--json",
  ], { encoding: "utf8" });

  assert.equal(result.status, 0);
  const body = JSON.parse(result.stdout);
  assert.equal(body.ok, true);
  assert.equal(body.command, "cert dry-run");
  assert.equal(body.mocked, true);
  assert.equal(body.result.certificateIssued, false);
  assert.equal(body.result.cleanup.ok, true);
  assert.match(result.stdout, /dns_cleanup/);
  assert.doesNotMatch(`${result.stdout}\n${result.stderr}`, /Authorization|PRIVATE KEY/i);
  assert.doesNotMatch(`${result.stdout}\n${result.stderr}`, /dry-run-dns01-txt-value|dry-run-challenge-token/);
});

test("cert dry-run rejects user-supplied raw challenge material flags", () => {
  const result = spawnSync(process.execPath, [
    cli,
    "cert",
    "dry-run",
    "--config",
    validConfigPath,
    "--zone",
    "prod.infra.local",
    "--fqdn",
    "signage-api.prod.infra.local",
    "--challenge-token",
    "do-not-accept-this-token",
  ], { encoding: "utf8" });

  assert.equal(result.status, 2);
  assert.match(result.stderr, /generated internally/);
  assert.doesNotMatch(result.stderr, /do-not-accept-this-token/);
});

function validHexShieldDocument() {
  const validation = validateConfigText(validProdConfig);
  assert.equal(validation.valid, true);
  return validation.config;
}

function sensitiveFixture() {
  return {
    token: "s9-dryrun-token-fragment",
    value: "s9-dryrun-dns01-value-fragment",
  };
}

function assertStepNames(resultOrSteps, expectedNames) {
  const steps = Array.isArray(resultOrSteps) ? resultOrSteps : resultOrSteps.steps;
  const names = steps.map((step) => step.name);
  for (const expectedName of expectedNames) {
    assert.ok(names.includes(expectedName), `expected dry-run step ${expectedName}; got ${names.join(", ")}`);
  }
}

function assertNoSensitiveMaterial(output, rawMaterial) {
  assert.doesNotMatch(output, new RegExp(rawMaterial.token));
  assert.doesNotMatch(output, new RegExp(rawMaterial.value));
}
