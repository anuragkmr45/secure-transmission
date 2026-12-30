import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  createIdempotencyKey,
  createSecureTransportPlan,
  createTransportConfigFromHexShield,
  describeTransportPlan,
  loadTokenFile,
  TransportPolicyError,
  validateTransportConfig,
} from "../internal/transport/transport.js";

test("production HTTPS transport accepts mTLS material and redacts diagnostics", () => {
  const files = makeMaterialFiles();
  const plan = createSecureTransportPlan({
    environment: "prod",
    profile: "mtls-service",
    endpointUrl: "https://manager.example.test/api",
    tls: {
      minVersion: "TLS1.3",
      caFile: files.caFile,
    },
    mtls: {
      enabled: true,
      clientAuth: "required",
      certFile: files.certFile,
      keyFile: files.keyFile,
    },
    auth: {
      tokenFile: files.tokenFile,
    },
  });

  assert.equal(plan.endpoint, "https://manager.example.test/api");
  assert.equal(plan.agentOptions.minVersion, "TLSv1.3");
  assert.equal(plan.agentOptions.rejectUnauthorized, true);
  assert.equal(plan.materialLoaded.token, true);
  assert.equal(plan.materialLoaded.cert, true);
  assert.match(plan.idempotencyKey, /^sck-/);

  const summary = describeTransportPlan(plan);
  assert.equal(summary.headers.authorization, "[REDACTED]");
  assert.equal(summary.agentOptions.key, "[REDACTED]");
  assert.doesNotMatch(JSON.stringify(summary), /token-fragment|client-key-material/);
});

test("production HTTP and unsafe TLS options are rejected", () => {
  const result = validateTransportConfig({
    environment: "prod",
    profile: "tls-server",
    endpointUrl: "http://manager.example.test",
    tls: {
      minVersion: "TLS1.0",
      insecureSkipVerify: true,
      rejectUnauthorized: false,
      verifyServerName: false,
    },
  });

  assert.equal(result.valid, false);
  assertIssueCode(result, "production_http_forbidden");
  assertIssueCode(result, "legacy_tls_forbidden");
  assertIssueCode(result, "insecure_skip_verify_forbidden");
  assertIssueCode(result, "reject_unauthorized_false");
  assertIssueCode(result, "server_name_verification_disabled");
});

test("plain HTTP is allowed only for dev-local in dev or lab", () => {
  const accepted = validateTransportConfig({
    environment: "dev",
    profile: "dev-local",
    endpointUrl: "http://127.0.0.1:8080",
    tls: {
      minVersion: "TLS1.2",
    },
  });

  assert.equal(accepted.valid, true);

  const rejected = validateTransportConfig({
    environment: "dev",
    profile: "tls-server",
    endpointUrl: "http://127.0.0.1:8080",
  });

  assert.equal(rejected.valid, false);
  assertIssueCode(rejected, "http_not_allowed");
});

test("mTLS profiles require cert and key files", () => {
  const result = validateTransportConfig({
    environment: "prod",
    profile: "mtls-service",
    endpointUrl: "https://manager.example.test",
    mtls: {
      enabled: true,
      clientAuth: "required",
    },
  });

  assert.equal(result.valid, false);
  assertIssueCode(result, "mtls_cert_file_required");
  assertIssueCode(result, "mtls_key_file_required");
});

test("TLS 1.2 production transport requires approved exception", () => {
  const failed = validateTransportConfig({
    environment: "prod",
    profile: "tls-server",
    endpointUrl: "https://manager.example.test",
    tls: {
      minVersion: "TLS1.2",
    },
  });

  assert.equal(failed.valid, false);
  assertIssueCode(failed, "tls12_exception_required");

  const passed = validateTransportConfig({
    environment: "prod",
    profile: "tls-server",
    endpointUrl: "https://manager.example.test",
    tls: {
      minVersion: "TLS1.2",
      allowTls12Fallback: true,
      tls12Exception: {
        approved: true,
        ticket: "SEC-1234",
        approvalDate: "2026-08-01T00:00:00Z",
        expiryOrReviewDate: "2099-08-01T00:00:00Z",
      },
    },
  });

  assert.equal(passed.valid, true);

  const missingDates = validateTransportConfig({
    environment: "prod",
    profile: "tls-server",
    endpointUrl: "https://manager.example.test",
    tls: {
      minVersion: "TLS1.2",
      allowTls12Fallback: true,
      tls12Exception: {
        approved: true,
        ticket: "SEC-1234",
      },
    },
  });

  assert.equal(missingDates.valid, false);
  assertIssueCode(missingDates, "tls12_exception_required");

  const expired = validateTransportConfig({
    environment: "prod",
    profile: "tls-server",
    endpointUrl: "https://manager.example.test",
    tls: {
      minVersion: "TLS1.2",
      allowTls12Fallback: true,
      tls12Exception: {
        approved: true,
        ticket: "SEC-1234",
        approvalDate: "2026-08-01T00:00:00Z",
        expiryOrReviewDate: "2026-08-02T00:00:00Z",
      },
    },
  });

  assert.equal(expired.valid, false);
  assertIssueCode(expired, "tls12_exception_required");
});

test("token-file loading trims token and rejects empty file safely", () => {
  const files = makeMaterialFiles();
  assert.equal(loadTokenFile(files.tokenFile), "token-fragment-token-fragment");

  const emptyTokenFile = join(files.dir, "empty-token");
  writeFileSync(emptyTokenFile, "\n");

  assert.throws(() => loadTokenFile(emptyTokenFile), TransportPolicyError);
});

test("HexShield config can be converted into transport config", () => {
  const files = makeMaterialFiles();
  const config = createTransportConfigFromHexShield(
    {
      environment: "prod",
      profile: "mtls-service",
      dns: {
        manager_api_url: "https://manager.example.test",
        auth: {
          token_file: files.tokenFile,
        },
      },
      ca: {
        trust_bundle_path: files.caFile,
      },
      tls_policy: {
        min_version: "TLS1.3",
      },
      mtls: {
        enabled: true,
        client_auth: "required",
      },
    },
    {
      certFile: files.certFile,
      keyFile: files.keyFile,
    },
  );

  assert.equal(config.endpointUrl, "https://manager.example.test");
  assert.equal(config.auth.tokenFile, files.tokenFile);
  assert.equal(config.mtls.certFile, files.certFile);
});

test("HexShield mTLS file fields convert into a usable transport plan", () => {
  const files = makeMaterialFiles();
  const config = createTransportConfigFromHexShield({
    environment: "prod",
    profile: "mtls-service",
    dns: {
      manager_api_url: "https://manager.example.test",
      auth: {
        token_file: files.tokenFile,
      },
    },
    tls_policy: {
      min_version: "TLS1.3",
    },
    mtls: {
      enabled: true,
      client_auth: "required",
      cert_file: files.certFile,
      key_file: files.keyFile,
      ca_file: files.caFile,
    },
  });

  const plan = createSecureTransportPlan(config);
  const summary = describeTransportPlan(plan);

  assert.equal(plan.materialLoaded.cert, true);
  assert.equal(plan.materialLoaded.key, true);
  assert.equal(plan.materialLoaded.ca, true);
  assert.equal(summary.headers.authorization, "[REDACTED]");
  assert.doesNotMatch(JSON.stringify(summary), /token-fragment|client-key-material/);
});

test("idempotency keys use a stable prefix", () => {
  assert.match(createIdempotencyKey("dns01"), /^dns01-/);
});

function makeMaterialFiles() {
  const dir = mkdtempSync(join(tmpdir(), "hexshield-transport-"));
  const tokenFile = join(dir, "token");
  const certFile = join(dir, "client.crt");
  const keyFile = join(dir, "client.key");
  const caFile = join(dir, "ca.pem");

  writeFileSync(tokenFile, "token-fragment-token-fragment\n");
  writeFileSync(certFile, "client-cert-material\n");
  writeFileSync(keyFile, "client-key-material\n");
  writeFileSync(caFile, "ca-bundle-material\n");

  return { dir, tokenFile, certFile, keyFile, caFile };
}

function assertIssueCode(result, code) {
  assert.ok(
    result.issues.some((issue) => issue.code === code),
    `expected issue code ${code}; got ${JSON.stringify(result.issues)}`,
  );
}
