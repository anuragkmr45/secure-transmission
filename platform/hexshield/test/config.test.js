import { readFileSync } from "node:fs";
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  loadConfigFromText,
  validateConfigText,
} from "../internal/config/loader.js";

const validProdConfig = readFileSync(new URL("../examples/config/hexshield.prod-mtls.yaml", import.meta.url), "utf8");

test("valid production mTLS config loads and resolves policy", () => {
  const result = loadConfigFromText(validProdConfig);

  assert.equal(result.config.app_id, "signage-api");
  assert.equal(result.config.environment, "prod");
  assert.equal(result.config.profile, "mtls-service");
  assert.equal(result.policy.minTlsVersion, "TLS1.3");
  assert.equal(result.policy.mtlsRequired, true);
  assert.equal(result.policy.clientCertificateRequired, true);
});

test("dev-local config can use explicit local HTTP only in dev", () => {
  const config = readFileSync(new URL("../examples/config/hexshield.dev-local.yaml", import.meta.url), "utf8");
  const result = validateConfigText(config);

  assert.equal(result.valid, true);
  assert.equal(result.policy.plainHttpAllowed, true);
});

test("production overlay cannot inherit dev HTTP allowance", () => {
  const result = validateConfigText(
    `
hex_shield:
  version: v1alpha1
  app_id: signage-api
  environment: dev
  profile: dev-local
  tls_policy:
    min_version: TLS1.2
    allow_plain_http: true
  overlays:
    prod:
      environment: prod
      profile: mtls-service
      tls_policy:
        min_version: TLS1.3
      mtls:
        enabled: true
        client_auth: required
`,
    { environment: "prod" },
  );

  assert.equal(result.valid, false);
  assertIssueCode(result, "production_http_forbidden");
});

test("production overlay passes when it clears dev HTTP allowance", () => {
  const result = validateConfigText(
    `
hex_shield:
  version: v1alpha1
  app_id: signage-api
  environment: dev
  profile: dev-local
  tls_policy:
    min_version: TLS1.2
    allow_plain_http: true
  overlays:
    prod:
      environment: prod
      profile: mtls-service
      tls_policy:
        min_version: TLS1.3
        allow_plain_http: false
        production_http_allowed: false
        verify_server_name: true
      mtls:
        enabled: true
        client_auth: required
`,
    { environment: "prod" },
  );

  assert.equal(result.valid, true);
  assert.equal(result.config.environment, "prod");
  assert.equal(result.config.profile, "mtls-service");
});

test("production rejects legacy TLS, disabled verification, and weak sslmode", () => {
  const result = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: unsafe-api
  environment: prod
  profile: tls-server
  tls_policy:
    min_version: TLS1.0
    insecureSkipVerify: true
    rejectUnauthorized: false
    verify: false
  native:
    sslmode: disable
`);

  assert.equal(result.valid, false);
  assertIssueCode(result, "legacy_tls_forbidden");
  assertIssueCode(result, "insecure_skip_verify_forbidden");
  assertIssueCode(result, "reject_unauthorized_false");
  assertIssueCode(result, "verification_disabled");
  assertIssueCode(result, "postgres_sslmode_forbidden");
});

test("unknown fields fail schema validation", () => {
  const result = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: unknown-field-api
  environment: prod
  profile: tls-server
  unsafe_extra: true
`);

  assert.equal(result.valid, false);
  assertIssueCode(result, "unknown_field");
});

test("production PQ TLS requires explicit governance", () => {
  const result = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: pq-api
  environment: prod
  profile: pq-tls-experimental
  pq_tls:
    enabled: true
    experimental: true
`);

  assert.equal(result.valid, false);
  assertIssueCode(result, "pq_governance_required");
});

test("production TLS 1.2 requires an approved exception", () => {
  const failed = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: tls12-api
  environment: prod
  profile: tls-server
  tls_policy:
    min_version: TLS1.2
`);

  assert.equal(failed.valid, false);
  assertIssueCode(failed, "tls12_exception_required");

  const passed = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: tls12-api
  environment: prod
  profile: tls-server
  tls_policy:
    min_version: TLS1.2
    allow_tls12_fallback: true
    tls12_exception:
      approved: true
      ticket: SEC-1234
      approval_date: "2026-08-01T00:00:00Z"
      expiry_or_review_date: "2099-08-01T00:00:00Z"
`);

  assert.equal(passed.valid, true);

  const missingDates = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: tls12-api
  environment: prod
  profile: tls-server
  tls_policy:
    min_version: TLS1.2
    allow_tls12_fallback: true
    tls12_exception:
      approved: true
      ticket: SEC-1234
`);

  assert.equal(missingDates.valid, false);
  assertIssueCode(missingDates, "tls12_exception_required");

  const expired = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: tls12-api
  environment: prod
  profile: tls-server
  tls_policy:
    min_version: TLS1.2
    allow_tls12_fallback: true
    tls12_exception:
      approved: true
      ticket: SEC-1234
      approval_date: "2026-08-01T00:00:00Z"
      expiry_or_review_date: "2026-08-02T00:00:00Z"
`);

  assert.equal(expired.valid, false);
  assertIssueCode(expired, "tls12_exception_required");
});

test("entropy os-hwrng minimal and strict configs validate", () => {
  const minimal = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: qrng-api
  environment: prod
  profile: tls-server
  tls_policy:
    min_version: TLS1.3
  entropy:
    mode: os-hwrng
`);
  assert.equal(minimal.valid, true);

  const strict = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: qrng-api
  environment: prod
  profile: tls-server
  tls_policy:
    min_version: TLS1.3
  entropy:
    mode: os-hwrng
    device: /dev/hwrng
    service: rngd
    require_kernel_entropy_pool: true
    evidence_dir: evidence/entropy
    expected_driver: supernet_qrng
    expected_available_driver: supernet_qrng
    require_rngd: true
    require_vendor_health: true
    allow_raw_seed_in_config: false
`);
  assert.equal(strict.valid, true);
});

test("entropy config rejects QRNG REST and raw seed fields", () => {
  for (const mode of ["qrng-rest", "rest", "api", "http", "https"]) {
    const result = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: qrng-api
  environment: lab
  profile: tls-server
  entropy:
    mode: ${mode}
`);
    assert.equal(result.valid, false);
    assertIssueCode(result, "entropy_mode_unsupported");
  }

  const rawSeedPathField = "seed" + "File";
  const seedResult = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: qrng-api
  environment: lab
  profile: tls-server
  entropy:
    mode: os-hwrng
    ${rawSeedPathField}: /tmp/not-allowed
    allow_raw_seed_in_config: true
`);
  assert.equal(seedResult.valid, false);
  assertIssueCode(seedResult, "unknown_field");
  assertIssueCode(seedResult, "entropy_raw_seed_forbidden");
});

test("PQC TLS modes validate safe policies and reject unsafe strict settings", () => {
  for (const mode of ["audit-only", "prefer-hybrid", "require-hybrid"]) {
    const result = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: pq-api
  environment: lab
  profile: pq-tls-experimental
  tls_policy:
    min_version: TLS1.3
  pq_tls:
    enabled: true
    experimental: true
    mode: ${mode}
    provider: openssl
    min_tls_version: TLSv1.3
    preferred_groups:
      - X25519MLKEM768
      - X25519
    allow_classical_fallback: ${mode === "require-hybrid" ? "false" : "true"}
    require_runtime_capability: ${mode === "audit-only" ? "false" : "true"}
    require_negotiated_group_evidence: ${mode === "require-hybrid" ? "true" : "false"}
    openssl:
      min_version: "3.5.0"
      require_default_provider: true
`);
    assert.equal(result.valid, true, JSON.stringify(result.issues));
  }

  const fallback = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: pq-api
  environment: lab
  profile: pq-tls-experimental
  tls_policy:
    min_version: TLS1.3
  pq_tls:
    enabled: true
    experimental: true
    mode: require-hybrid
    provider: openssl
    min_tls_version: TLSv1.3
    preferred_groups:
      - X25519MLKEM768
    allow_classical_fallback: true
    require_runtime_capability: true
    require_negotiated_group_evidence: true
`);
  assert.equal(fallback.valid, false);
  assertIssueCode(fallback, "pq_classical_fallback_forbidden");

  const tls12 = validateConfigText(`
hex_shield:
  version: v1alpha1
  app_id: pq-api
  environment: lab
  profile: pq-tls-experimental
  tls_policy:
    min_version: TLS1.2
  pq_tls:
    enabled: true
    experimental: true
    mode: require-hybrid
    provider: openssl
    min_tls_version: TLSv1.2
    preferred_groups:
      - X25519MLKEM768
    allow_classical_fallback: false
    require_runtime_capability: true
    require_negotiated_group_evidence: true
`);
  assert.equal(tls12.valid, false);
  assertIssueCode(tls12, "pq_tls13_required");
});

function assertIssueCode(result, code) {
  assert.ok(
    result.issues.some((issue) => issue.code === code),
    `expected issue code ${code}; got ${JSON.stringify(result.issues)}`,
  );
}
