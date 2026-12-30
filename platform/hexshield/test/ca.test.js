import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  assertCaProviderCapabilities,
  validateCaProvider,
  validateCaProviderCapabilities,
} from "../internal/ca/provider.js";
import {
  createStepCaProvider,
  describeStepCaConfig,
  STEP_CA_CAPABILITIES,
  validateStepCaConfig,
} from "../internal/ca/stepca/client.js";
import { validateConfigText } from "../internal/config/loader.js";

const cli = new URL("../cmd/hexshield/hexshield.js", import.meta.url).pathname;
const validProdConfig = readFileSync(new URL("../examples/config/hexshield.prod-mtls.yaml", import.meta.url), "utf8");

test("step-ca provider satisfies the S8 CA provider contract without issuance methods", async () => {
  const provider = createStepCaProvider(validHexShieldDocument());
  const providerValidation = validateCaProvider(provider);
  const capabilities = await provider.capabilities();

  assert.equal(providerValidation.valid, true);
  assert.equal(capabilities.provider, "step-ca");
  assert.ok(capabilities.protocols.includes("acme"));
  assert.ok(capabilities.challengeTypes.includes("dns-01"));
  assert.ok(capabilities.operations.includes("validateConfig"));
  assert.equal(capabilities.issuesCertificates, false);
  assert.equal(provider.issueCertificate, undefined);
});

test("CA provider capabilities require ACME DNS-01 skeleton support", () => {
  const valid = assertCaProviderCapabilities(STEP_CA_CAPABILITIES);
  assert.equal(valid.provider, "step-ca");

  const invalid = validateCaProviderCapabilities({
    provider: "unsafe-ca",
    protocols: ["acme"],
    challengeTypes: ["http-01"],
    operations: ["capabilities"],
  });

  assert.equal(invalid.valid, false);
  assertIssueCode(invalid, "dns01_challenge_required");
  assertIssueCode(invalid, "operation_required");
});

test("step-ca config validates private ACME directory and trust settings", () => {
  const validation = validateStepCaConfig(validHexShieldDocument());

  assert.equal(validation.valid, true);
  assert.equal(validation.config.provider, "step-ca");
  assert.equal(validation.config.acmeDirectoryUrl, "https://ca.security.prod.infra.local/acme/internal/directory");
  assert.equal(validation.config.trustBundlePath, "/etc/hexshield/trust/onprem-root.pem");

  const summary = describeStepCaConfig(validHexShieldDocument());
  assert.equal(summary.provider, "step-ca");
  assert.equal(summary.mtls.keyFile, "[REDACTED]");
  assert.doesNotMatch(JSON.stringify(summary), /inline-ca-key-fragment/);
});

test("step-ca config rejects production HTTP and unsafe verification bypasses", () => {
  const validation = validateStepCaConfig({
    hex_shield: {
      version: "v1alpha1",
      app_id: "ca-http-test",
      environment: "prod",
      profile: "tls-server",
      ca: {
        provider: "step-ca",
        acme_directory_url: "http://ca.security.prod.infra.local/acme/internal/directory",
        trust_bundle_path: "/etc/hexshield/trust/onprem-root.pem",
      },
      tls_policy: {
        min_version: "TLS1.3",
        insecureSkipVerify: true,
        rejectUnauthorized: false,
        verify_server_name: false,
      },
    },
  });

  assert.equal(validation.valid, false);
  assertIssueCode(validation, "production_http_forbidden");
  assertIssueCode(validation, "https_required");
  assertIssueCode(validation, "insecure_skip_verify_forbidden");
  assertIssueCode(validation, "reject_unauthorized_false");
  assertIssueCode(validation, "server_name_verification_disabled");
});

test("step-ca config rejects missing trust bundle and inline CA secret material", () => {
  const validation = validateStepCaConfig({
    hex_shield: {
      version: "v1alpha1",
      app_id: "ca-secret-test",
      environment: "prod",
      profile: "tls-server",
      ca: {
        provider: "step-ca",
        acme_directory_url: "https://ca.security.prod.infra.local/acme/internal/directory",
        private_key_pem: "inline-ca-key-fragment",
      },
      tls_policy: {
        min_version: "TLS1.3",
        verify_server_name: true,
      },
    },
  });

  assert.equal(validation.valid, false);
  assertIssueCode(validation, "trust_bundle_required");
  assertIssueCode(validation, "inline_ca_secret_forbidden");
  assert.doesNotMatch(JSON.stringify(validation), /inline-ca-key-fragment/);
});

test("hexshield config validation includes step-ca config checks", () => {
  const valid = validateConfigText(validProdConfig);
  assert.equal(valid.valid, true);

  const invalid = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: invalid-ca-test
  environment: prod
  profile: tls-server
  ca:
    provider: step-ca
    acme_directory_url: http://ca.security.prod.infra.local/acme/internal/directory
    trust_bundle_path: /etc/hexshield/trust/onprem-root.pem
  tls_policy:
    min_version: TLS1.3
    verify_server_name: true
`);

  assert.equal(invalid.valid, false);
  assertIssueCode(invalid, "production_http_forbidden");
});

test("operator can validate step-ca config through the CLI without issuance", () => {
  const result = spawnSync(process.execPath, [
    cli,
    "validate",
    "--config",
    new URL("../examples/config/hexshield.prod-mtls.yaml", import.meta.url).pathname,
    "--json",
  ], { encoding: "utf8" });

  assert.equal(result.status, 0);
  const body = JSON.parse(result.stdout);
  assert.equal(body.valid, true);
  assert.equal(body.environment, "prod");
  assert.doesNotMatch(`${result.stdout}\n${result.stderr}`, /inline-ca-key-fragment|Authorization/i);
});

function validHexShieldDocument() {
  return {
    hex_shield: {
      version: "v1alpha1",
      app_id: "signage-api",
      environment: "prod",
      profile: "mtls-service",
      ca: {
        provider: "step-ca",
        acme_directory_url: "https://ca.security.prod.infra.local/acme/internal/directory",
        trust_bundle_path: "/etc/hexshield/trust/onprem-root.pem",
        directory_timeout_seconds: 30,
      },
      tls_policy: {
        min_version: "TLS1.3",
        verify_server_name: true,
      },
      mtls: {
        enabled: true,
        client_auth: "required",
        cert_file: "/etc/hexshield/certs/signage-api-client.crt",
        key_file: "/etc/hexshield/private/signage-api-client.key",
        ca_file: "/etc/hexshield/trust/onprem-root.pem",
      },
    },
  };
}

function assertIssueCode(result, code) {
  assert.ok(
    result.issues.some((issue) => issue.code === code),
    `expected issue code ${code}; got ${JSON.stringify(result.issues)}`,
  );
}
