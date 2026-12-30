import { execFile, execFileSync, spawnSync } from "node:child_process";
import { chmod, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import test from "node:test";
import assert from "node:assert/strict";

const execFileAsync = promisify(execFile);
const packagePath = new URL("../package.json", import.meta.url);
const secretScanPath = new URL("../scripts/secret-scan.js", import.meta.url);
const scriptPath = new URL("../scripts/qa/hexdns-live-gate.mjs", import.meta.url);

test("HexDNS live QA package commands are prepared", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const secretScan = await readFile(secretScanPath, "utf8");

  assert.equal(packageJson.scripts["qa:hexdns:contract"], "node scripts/qa/hexdns-live-gate.mjs contract");
  assert.equal(packageJson.scripts["qa:hexdns:dns01-live"], "node scripts/qa/hexdns-live-gate.mjs dns01-live");
  assert.equal(
    packageJson.scripts["qa:hexdns:application-record-live"],
    "node scripts/qa/hexdns-live-gate.mjs application-record-live",
  );
  assert.equal(packageJson.scripts["qa:hexdns:authoritative-live"], "node scripts/qa/hexdns-live-gate.mjs authoritative-live");
  assert.equal(packageJson.scripts["qa:hexdns:cleanup-live"], "node scripts/qa/hexdns-live-gate.mjs cleanup-live");
  assert.equal(packageJson.scripts["qa:hexdns:full"], "node scripts/qa/hexdns-live-gate.mjs full");
  assert.match(secretScan, /scripts\/qa\/hexdns-live-gate\.mjs/);
});

test("HexDNS live QA command refuses to run without explicit opt-in", async () => {
  const result = await runGate(["contract"], {});
  assert.equal(result.code, 2);
  assert.equal(result.body.status, "SKIPPED");
  assert.equal(result.body.skipped_not_passed, true);
  assert.equal(result.body.contains_live_hexdns_evidence, false);
  assert.equal(result.body.qa_full_claimed, false);
});

test("HexDNS live QA command blocks unsafe inputs and production domains by default", async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "hexshield-hexdns-live-test-"));
  try {
    const tokenFile = join(tempRoot, "token");
    const caFile = join(tempRoot, "ca.pem");
    await writeFile(tokenFile, "scoped-token-placeholder\n", { mode: 0o600 });
    await writeFile(caFile, "ca-placeholder\n", { mode: 0o644 });
    const result = await runGate(["dns01-live"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.prod.example.com",
      HEXDNS_MANAGER_API_URL: "https://hexdns-manager.lab.example.test",
      HEXDNS_SCOPED_TOKEN_FILE: tokenFile,
      HEXDNS_MANAGER_CA_FILE: caFile,
      HEXDNS_SCOPES: "dns01",
      POWERDNS_API_KEY: "refused-direct-backend-placeholder",
    });
    assert.equal(result.code, 3);
    assert.equal(result.body.status, "BLOCKED_EXTERNAL");
    assert.equal(result.body.blocked_not_passed, true);
    assert.match(result.body.reason, /direct HexDNS database, PowerDNS, zone-file, or broad credential inputs are refused/);
    assert.deepEqual(result.body.refused_inputs, ["POWERDNS_API_KEY"]);
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("HexDNS live QA blocks unsafe token custody and missing trust material", async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "hexshield-hexdns-live-test-"));
  try {
    const tokenFile = join(tempRoot, "token");
    const tokenLink = join(tempRoot, "token-link");
    await writeFile(tokenFile, "scoped-token-placeholder\n", { mode: 0o600 });
    await chmod(tokenFile, 0o644);

    const broadToken = await runGate(["dns01-live"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.hexshield.test",
      HEXDNS_MANAGER_API_URL: "https://hexdns-manager.lab.example.test",
      HEXDNS_SCOPED_TOKEN_FILE: tokenFile,
      HEXDNS_SCOPES: "dns01:read,dns01:present,dns01:cleanup,dns01:check,dns01:zone:hexshield.test.",
    });
    assert.equal(broadToken.code, 3);
    assert.equal(broadToken.body.material_env, "HEXDNS_SCOPED_TOKEN_FILE");
    assert.equal(broadToken.body.material_issue_code, "material_file_permissions_too_broad");
    assert.equal(broadToken.body.protected_material, true);
    assert.doesNotMatch(JSON.stringify(broadToken.body), /scoped-token-placeholder/);
    assert.doesNotMatch(JSON.stringify(broadToken.body), new RegExp(escapeRegExp(tokenFile)));

    await chmod(tokenFile, 0o600);
    await symlink(tokenFile, tokenLink);
    const symlinkToken = await runGate(["dns01-live"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.hexshield.test",
      HEXDNS_MANAGER_API_URL: "https://hexdns-manager.lab.example.test",
      HEXDNS_SCOPED_TOKEN_FILE: tokenLink,
      HEXDNS_SCOPES: "dns01",
    });
    assert.equal(symlinkToken.code, 3);
    assert.equal(symlinkToken.body.material_issue_code, "material_file_symlink_forbidden");
    assert.doesNotMatch(JSON.stringify(symlinkToken.body), new RegExp(escapeRegExp(tokenFile)));
    assert.doesNotMatch(JSON.stringify(symlinkToken.body), new RegExp(escapeRegExp(tokenLink)));

    const missingTrust = await runGate(["dns01-live"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.hexshield.test",
      HEXDNS_MANAGER_API_URL: "https://hexdns-manager.lab.example.test",
      HEXDNS_SCOPED_TOKEN_FILE: tokenFile,
      HEXDNS_SCOPES: "dns01",
    });
    assert.equal(missingTrust.code, 3);
    assert.match(missingTrust.body.reason, /HEXDNS_MANAGER_CA_FILE or HEXDNS_MANAGER_TRUST_BUNDLE_FILE is required/);
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("HexDNS live QA blocks incomplete Manager API mTLS configuration", async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "hexshield-hexdns-live-test-"));
  try {
    const tokenFile = join(tempRoot, "token");
    const caFile = join(tempRoot, "ca.pem");
    const clientCertFile = join(tempRoot, "client.crt");
    await writeFile(tokenFile, "scoped-token-placeholder\n", { mode: 0o600 });
    await writeFile(caFile, "ca-placeholder\n", { mode: 0o644 });
    await writeFile(clientCertFile, "client-cert-placeholder\n", { mode: 0o644 });

    const result = await runGate(["dns01-live"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.hexshield.test",
      HEXDNS_MANAGER_API_URL: "https://hexdns-manager.lab.example.test",
      HEXDNS_SCOPED_TOKEN_FILE: tokenFile,
      HEXDNS_MANAGER_CA_FILE: caFile,
      HEXDNS_MANAGER_CLIENT_CERT_FILE: clientCertFile,
      HEXDNS_SCOPES: "dns01",
    });

    assert.equal(result.code, 3);
    assert.match(result.body.reason, /mTLS requires both client certificate and client key files/);
    assert.equal(result.body.mtls_client_certificate_configured, true);
    assert.equal(result.body.mtls_client_key_configured, false);
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("HexDNS application-record live QA remains blocked without enabled contract-version config", async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "hexshield-hexdns-live-test-"));
  try {
    const tokenFile = join(tempRoot, "token");
    const caFile = join(tempRoot, "ca.pem");
    await writeFile(tokenFile, "scoped-token-placeholder\n", { mode: 0o600 });
    await writeFile(caFile, "ca-placeholder\n", { mode: 0o644 });
    const result = await runGate(["application-record-live"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.hexshield.test",
      HEXDNS_MANAGER_API_URL: "https://hexdns-manager.lab.example.test",
      HEXDNS_SCOPED_TOKEN_FILE: tokenFile,
      HEXDNS_MANAGER_CA_FILE: caFile,
      HEXDNS_SCOPES: "application-records",
      HEXDNS_APPLICATION_RECORDS_ENABLED: "false",
    });
    assert.equal(result.code, 3);
    assert.equal(result.body.status, "BLOCKED_EXTERNAL");
    assert.equal(result.body.generic_record_crud_substitute_allowed, false);
    assert.equal(result.body.contains_live_hexdns_evidence, false);
    assert.match(result.body.reason, /enabled live application-record automation and exact contract-version configuration/);
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("HexDNS live QA blocks HTTP Manager API unless explicit lab HTTP is enabled", async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "hexshield-hexdns-live-test-"));
  try {
    const tokenFile = join(tempRoot, "token");
    await writeFile(tokenFile, "scoped-token-placeholder\n", { mode: 0o600 });
    const result = await runGate(["application-record-live"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.hexshield.test",
      HEXDNS_MANAGER_API_URL: "http://127.0.0.1:18080",
      HEXDNS_SCOPED_TOKEN_FILE: tokenFile,
      HEXDNS_SCOPES: "application-records",
      HEXDNS_APPLICATION_RECORDS_ENABLED: "true",
      HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION: "hexdns-hexshield-application-record-v1",
    });
    assert.equal(result.code, 3);
    assert.match(result.body.reason, /HTTP only with HEXDNS_LIVE_ALLOW_HTTP=true/);
    assert.equal(result.body.contains_live_hexdns_evidence, false);
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("HexDNS application-record live QA verifies dedicated Manager API workflow", async (t) => {
  if (!opensslAvailable()) {
    t.skip("openssl is required for temporary HexDNS live TLS material");
    return;
  }
  const tempRoot = await mkdtemp(join(tmpdir(), "hexshield-hexdns-live-test-"));
  let server;
  try {
    const tokenFile = join(tempRoot, "token");
    const material = await testTlsMaterial(tempRoot);
    await writeFile(tokenFile, "scoped-token-placeholder-live-capabilities\n", { mode: 0o600 });
    const calls = [];
    server = await startHexDnsManagerFixture(material, calls);
    const result = await runGate(["application-record-live"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.hexshield.test",
      HEXDNS_MANAGER_API_URL: `https://127.0.0.1:${server.address().port}`,
      HEXDNS_SCOPED_TOKEN_FILE: tokenFile,
      HEXDNS_MANAGER_CA_FILE: material.caCert,
      HEXDNS_SCOPES: "hexshield:read,hexshield:application_records:write",
      HEXDNS_APPLICATION_RECORDS_ENABLED: "true",
      HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION: "hexdns-hexshield-application-record-v1",
      HEXDNS_APPLICATION_RECORD_VALUES: "192.0.2.10",
    });
    assert.equal(result.code, 0, JSON.stringify(result.body));
    assert.equal(result.body.status, "LIVE_HEXDNS_APPLICATION_RECORD_WORKFLOW_VERIFIED");
    assert.equal(result.body.contains_live_hexdns_evidence, true);
    assert.equal(result.body.live_endpoint_evidence, true);
    assert.equal(result.body.authoritative_dns_evidence, true);
    assert.equal(result.body.request_accepted_is_live_proof, false);
    assert.equal(result.body.capabilities.contract_version, "hexdns-hexshield-application-record-v1");
    assert.equal(result.body.capabilities.complete_rrset_required, true);
    assert.equal(result.body.capabilities.approved_gateway_vip_required, true);
    assert.equal(result.body.application_record_workflow.fqdn, "app.hexshield.test");
    assert.equal(result.body.application_record_workflow.record_type, "A");
    assert.deepEqual(result.body.application_record_workflow.values, ["192.0.2.10"]);
    assert.equal(result.body.application_record_workflow.authoritative_verification, "observed");
    assert.equal(result.body.checks.request_accepted_not_live_proof, true);
    assert.equal(result.body.checks.desired_state_matches_request, true);
    assert.equal(result.body.checks.observed_state_matches_request, true);
    assert.equal(result.body.checks.authoritative_observation_verified, true);
    assert.equal(calls.length, 6);
    assert.equal(calls[0].method, "GET");
    assert.equal(calls[0].url, "/api/v1/integrations/hexshield/capabilities");
    assert.equal(calls[1].method, "POST");
    assert.equal(calls[1].url, "/api/v1/integrations/hexshield/application-records");
    assert.equal(calls[1].idempotencyKey, "hexdns-live-application-record-live-1");
    assert.deepEqual(calls[1].body, {
      serviceIdentity: "hexshield-control-plane",
      applicationId: "11111111-1111-4111-8111-111111111111",
      applicationGeneration: "1",
      applicationOwner: "hexshield-live-test",
      environment: "lab",
      site: "local",
      zone: "hexshield.test.",
      fqdn: "app.hexshield.test",
      recordType: "A",
      values: ["192.0.2.10"],
      gatewayClusterId: "gateway-a",
      approvedGatewayVIPs: ["192.0.2.10"],
      ttl: 60,
      correlationId: "hexdns-live-application-record-live-1",
      requestExpiresAt: calls[1].body.requestExpiresAt,
      approvalContext: {
        approvalId: "hexshield-live-test-approval",
        approvedBy: "hexshield-test-operator",
        approvedAt: "2026-08-06T00:00:00.000Z",
        reason: "HexShield live application-record integration test",
      },
    });
    assert.equal(calls[2].url, "/api/v1/integrations/hexshield/application-records/change-live-1?fqdn=app.hexshield.test&recordType=A");
    assert.equal(calls[3].url, "/api/v1/integrations/hexshield/application-records/change-live-1/desired-state?fqdn=app.hexshield.test&recordType=A");
    assert.equal(calls[4].url, "/api/v1/integrations/hexshield/application-records/change-live-1/observed-state?fqdn=app.hexshield.test&recordType=A");
    assert.equal(calls[5].url, "/api/v1/integrations/hexshield/application-records/change-live-1/authoritative-verification?fqdn=app.hexshield.test&recordType=A");
    assert.equal(calls[0].authorization, "Bearer scoped-token-placeholder-live-capabilities");
    assert.equal(result.body.trust_source, "file");
    assert.equal(result.body.mtls, "not_configured");
    assert.doesNotMatch(JSON.stringify(result.body), /scoped-token-placeholder-live-capabilities|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    if (server?.listening) {
      await new Promise((resolve) => server.close(resolve));
    }
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("HexDNS DNS-01 live QA verifies present check cleanup without returning the TXT value", async (t) => {
  if (!opensslAvailable()) {
    t.skip("openssl is required for temporary HexDNS live TLS material");
    return;
  }
  const tempRoot = await mkdtemp(join(tmpdir(), "hexshield-hexdns-live-test-"));
  let server;
  try {
    const tokenFile = join(tempRoot, "dns01-token");
    const material = await testTlsMaterial(tempRoot);
    await writeFile(tokenFile, "scoped-token-placeholder-dns01\n", { mode: 0o600 });
    const calls = [];
    server = await startHexDnsManagerFixture(material, calls);
    const result = await runGate(["dns01-live"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.hexshield.test",
      HEXDNS_MANAGER_API_URL: `https://127.0.0.1:${server.address().port}`,
      HEXDNS_SCOPED_TOKEN_FILE: tokenFile,
      HEXDNS_MANAGER_CA_FILE: material.caCert,
      HEXDNS_SCOPES: "dns01",
      HEXDNS_DNS01_IDEMPOTENCY_KEY_PREFIX: "dns01-live-regression",
    });
    assert.equal(result.code, 0, JSON.stringify(result.body));
    assert.equal(result.body.status, "LIVE_HEXDNS_DNS01_WORKFLOW_VERIFIED");
    assert.equal(result.body.contains_live_hexdns_evidence, true);
    assert.equal(result.body.authoritative_dns_evidence, true);
    assert.equal(result.body.request_accepted_is_live_proof, false);
    assert.equal(result.body.dns01_workflow.challenge_fqdn, "_acme-challenge.app.hexshield.test.");
    assert.equal(result.body.dns01_workflow.challenge_value_redaction.status, "redacted");
    assert.equal(result.body.dns01_workflow.challenge_value_redaction.length, calls[0].body.value.length);
    assert.equal(result.body.checks.dns01_present_accepted, true);
    assert.equal(result.body.checks.dns01_authoritative_observed, true);
    assert.equal(result.body.checks.dns01_cleanup_accepted, true);
    assert.equal(result.body.checks.idempotency_keys_used, true);
    assert.equal(calls.length, 3);
    assert.equal(calls[0].url, "/api/v1/integrations/acme-dns01/present");
    assert.equal(calls[1].url, "/api/v1/integrations/acme-dns01/check");
    assert.equal(calls[2].url, "/api/v1/integrations/acme-dns01/cleanup");
    assert.equal(calls[0].idempotencyKey, "dns01-live-regression:present");
    assert.equal(calls[1].idempotencyKey, "dns01-live-regression:check");
    assert.equal(calls[2].idempotencyKey, "dns01-live-regression:cleanup");
    assert.equal(calls[0].authorization, "Bearer scoped-token-placeholder-dns01");
    assert.equal(calls[1].body.expected_value, calls[0].body.value);
    assert.equal(calls[2].body.value, calls[0].body.value);
    assert.doesNotMatch(JSON.stringify(result.body), new RegExp(escapeRegExp(calls[0].body.value)));
    assert.doesNotMatch(JSON.stringify(result.body), /scoped-token-placeholder-dns01|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    if (server?.listening) {
      await new Promise((resolve) => server.close(resolve));
    }
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("HexDNS DNS-01 live QA supports explicit lab HTTP Manager API", async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "hexshield-hexdns-live-test-"));
  let server;
  try {
    const tokenFile = join(tempRoot, "dns01-token");
    await writeFile(tokenFile, "scoped-token-placeholder-dns01-http\n", { mode: 0o600 });
    const calls = [];
    server = await startHexDnsManagerHttpFixture(calls);
    const result = await runGate(["dns01-live"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.hexshield.test",
      HEXDNS_MANAGER_API_URL: `http://127.0.0.1:${server.address().port}`,
      HEXDNS_LIVE_ALLOW_HTTP: "true",
      HEXSHIELD_DEPLOYMENT_PROFILE: "lab",
      HEXDNS_SCOPED_TOKEN_FILE: tokenFile,
      HEXDNS_SCOPES: "dns01",
      HEXDNS_DNS01_IDEMPOTENCY_KEY_PREFIX: "dns01-live-http-regression",
    });
    assert.equal(result.code, 0, JSON.stringify(result.body));
    assert.equal(result.body.status, "LIVE_HEXDNS_DNS01_WORKFLOW_VERIFIED");
    assert.equal(result.body.endpoint_scheme, "http");
    assert.equal(result.body.lab_http_allowed, true);
    assert.equal(result.body.trust_source, "not_required_for_lab_http");
    assert.equal(calls.length, 3);
    assert.equal(calls[0].url, "/api/v1/integrations/acme-dns01/present");
    assert.equal(calls[0].authorization, "Bearer scoped-token-placeholder-dns01-http");
    assert.doesNotMatch(JSON.stringify(result.body), new RegExp(escapeRegExp(calls[0].body.value)));
    assert.doesNotMatch(JSON.stringify(result.body), /scoped-token-placeholder-dns01-http|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    if (server?.listening) {
      await new Promise((resolve) => server.close(resolve));
    }
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("HexDNS application-record live QA supports explicit lab HTTP Manager API", async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "hexshield-hexdns-live-test-"));
  let server;
  try {
    const tokenFile = join(tempRoot, "token");
    await writeFile(tokenFile, "scoped-token-placeholder-lab-http\n", { mode: 0o600 });
    const calls = [];
    server = await startHexDnsManagerHttpFixture(calls);
    const result = await runGate(["application-record-live"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.hexshield.test",
      HEXDNS_MANAGER_API_URL: `http://127.0.0.1:${server.address().port}`,
      HEXDNS_LIVE_ALLOW_HTTP: "true",
      HEXSHIELD_DEPLOYMENT_PROFILE: "lab",
      HEXDNS_SCOPED_TOKEN_FILE: tokenFile,
      HEXDNS_SCOPES: "hexshield:read,hexshield:application_records:write",
      HEXDNS_APPLICATION_RECORDS_ENABLED: "true",
      HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION: "hexdns-hexshield-application-record-v1",
      HEXDNS_APPLICATION_RECORD_VALUES: "192.0.2.10",
    });
    assert.equal(result.code, 0, JSON.stringify(result.body));
    assert.equal(result.body.status, "LIVE_HEXDNS_APPLICATION_RECORD_WORKFLOW_VERIFIED");
    assert.equal(result.body.endpoint_scheme, "http");
    assert.equal(result.body.lab_http_allowed, true);
    assert.equal(result.body.trust_source, "not_required_for_lab_http");
    assert.equal(result.body.contains_live_hexdns_evidence, true);
    assert.equal(calls.length, 6);
    assert.equal(calls[0].url, "/api/v1/integrations/hexshield/capabilities");
    assert.equal(calls[1].authorization, "Bearer scoped-token-placeholder-lab-http");
    assert.doesNotMatch(JSON.stringify(result.body), /scoped-token-placeholder-lab-http|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    if (server?.listening) {
      await new Promise((resolve) => server.close(resolve));
    }
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("HexDNS live contract QA verifies DNS-01 capabilities without mutation", async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "hexshield-hexdns-live-test-"));
  let server;
  try {
    const tokenFile = join(tempRoot, "dns01-token");
    await writeFile(tokenFile, "scoped-token-placeholder-dns01-contract\n", { mode: 0o600 });
    const calls = [];
    server = await startHexDnsManagerHttpFixture(calls);
    const result = await runGate(["contract"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.hexshield.test",
      HEXDNS_MANAGER_API_URL: `http://127.0.0.1:${server.address().port}`,
      HEXDNS_SCOPED_TOKEN_FILE: tokenFile,
      HEXDNS_LIVE_ALLOW_HTTP: "true",
      HEXSHIELD_DEPLOYMENT_PROFILE: "lab",
      HEXDNS_SCOPES: "dns01:read,dns01:present,dns01:cleanup,dns01:check,dns01:zone:hexshield.test.",
    });
    assert.equal(result.code, 0, JSON.stringify(result.body));
    assert.equal(result.body.status, "LIVE_HEXDNS_DNS01_CONTRACT_VERIFIED");
    assert.equal(result.body.mutation_performed, false);
    assert.equal(result.body.checks.mutation_performed, false);
    assert.equal(result.body.checks.required_operations_present, true);
    assert.equal(result.body.checks.txt_only, true);
    assert.equal(result.body.checks.ttl_allows_60_seconds, true);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].method, "GET");
    assert.equal(calls[0].url, "/api/v1/integrations/acme-dns01/capabilities");
    assert.equal(calls[0].authorization, "Bearer scoped-token-placeholder-dns01-contract");
    assert.doesNotMatch(JSON.stringify(result.body), /scoped-token-placeholder-dns01-contract|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    if (server?.listening) {
      await new Promise((resolve) => server.close(resolve));
    }
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("HexDNS full live QA verifies DNS-01 and application-record workflows with split scoped tokens", async (t) => {
  if (!opensslAvailable()) {
    t.skip("openssl is required for temporary HexDNS live TLS material");
    return;
  }
  const tempRoot = await mkdtemp(join(tmpdir(), "hexshield-hexdns-live-test-"));
  let server;
  try {
    const appTokenFile = join(tempRoot, "application-record-token");
    const dns01TokenFile = join(tempRoot, "dns01-token");
    const material = await testTlsMaterial(tempRoot);
    await writeFile(appTokenFile, "scoped-token-placeholder-application-records\n", { mode: 0o600 });
    await writeFile(dns01TokenFile, "scoped-token-placeholder-full-dns01\n", { mode: 0o600 });
    const calls = [];
    server = await startHexDnsManagerFixture(material, calls);
    const result = await runGate(["full"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.hexshield.test",
      HEXDNS_MANAGER_API_URL: `https://127.0.0.1:${server.address().port}`,
      HEXDNS_SCOPED_TOKEN_FILE: appTokenFile,
      HEXDNS_DNS01_SCOPED_TOKEN_FILE: dns01TokenFile,
      HEXDNS_APPLICATION_RECORD_SCOPED_TOKEN_FILE: appTokenFile,
      HEXDNS_MANAGER_CA_FILE: material.caCert,
      HEXDNS_SCOPES: "dns01,hexshield:read,hexshield:application_records:write",
      HEXDNS_DNS01_IDEMPOTENCY_KEY_PREFIX: "full-dns01-regression",
      HEXDNS_APPLICATION_RECORDS_ENABLED: "true",
      HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION: "hexdns-hexshield-application-record-v1",
      HEXDNS_APPLICATION_RECORD_VALUES: "192.0.2.10",
    });
    assert.equal(result.code, 0, JSON.stringify(result.body));
    assert.equal(result.body.status, "LIVE_HEXDNS_DNS01_AND_APPLICATION_RECORD_WORKFLOWS_VERIFIED");
    assert.equal(result.body.contains_live_hexdns_evidence, true);
    assert.equal(result.body.checks.dns01_authoritative_observed, true);
    assert.equal(result.body.checks.application_record_authoritative_observed, true);
    assert.equal(calls.length, 9);
    assert.deepEqual(calls.slice(0, 3).map((call) => call.url), [
      "/api/v1/integrations/acme-dns01/present",
      "/api/v1/integrations/acme-dns01/check",
      "/api/v1/integrations/acme-dns01/cleanup",
    ]);
    assert.equal(calls[0].authorization, "Bearer scoped-token-placeholder-full-dns01");
    assert.equal(calls[3].authorization, "Bearer scoped-token-placeholder-application-records");
    assert.doesNotMatch(JSON.stringify(result.body), new RegExp(escapeRegExp(calls[0].body.value)));
    assert.doesNotMatch(JSON.stringify(result.body), /scoped-token-placeholder-full-dns01|scoped-token-placeholder-application-records|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    if (server?.listening) {
      await new Promise((resolve) => server.close(resolve));
    }
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("HexDNS full live QA verifies retained DNS-01 intent status read-only", async (t) => {
  if (!opensslAvailable()) {
    t.skip("openssl is required for temporary HexDNS live TLS material");
    return;
  }
  const tempRoot = await mkdtemp(join(tmpdir(), "hexshield-hexdns-live-test-"));
  let server;
  try {
    const appTokenFile = join(tempRoot, "application-record-token");
    const dns01TokenFile = join(tempRoot, "dns01-token");
    const material = await testTlsMaterial(tempRoot);
    await writeFile(appTokenFile, "scoped-token-placeholder-readonly-app\n", { mode: 0o600 });
    await writeFile(dns01TokenFile, "scoped-token-placeholder-readonly-dns01\n", { mode: 0o600 });
    const calls = [];
    server = await startHexDnsManagerFixture(material, calls);
    const result = await runGate(["full"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.hexshield.test",
      HEXDNS_MANAGER_API_URL: `https://127.0.0.1:${server.address().port}`,
      HEXDNS_SCOPED_TOKEN_FILE: appTokenFile,
      HEXDNS_DNS01_SCOPED_TOKEN_FILE: dns01TokenFile,
      HEXDNS_APPLICATION_RECORD_SCOPED_TOKEN_FILE: appTokenFile,
      HEXDNS_MANAGER_CA_FILE: material.caCert,
      HEXDNS_SCOPES: "dns01,hexshield:read,hexshield:application_records:write",
      HEXDNS_DNS01_INTENT_ID: "dns01-retained-1",
      HEXDNS_APPLICATION_RECORDS_ENABLED: "true",
      HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION: "hexdns-hexshield-application-record-v1",
      HEXDNS_APPLICATION_RECORD_VALUES: "192.0.2.10",
      HEXDNS_APPLICATION_RECORD_CHANGE_ID: "change-live-1",
    });
    assert.equal(result.code, 0, JSON.stringify(result.body));
    assert.equal(result.body.status, "LIVE_HEXDNS_DNS01_AND_APPLICATION_RECORD_WORKFLOWS_VERIFIED");
    assert.equal(result.body.dns01_workflow.existing_intent_read_only, true);
    assert.equal(result.body.checks.dns01_agent_publication_verified, true);
    assert.equal(result.body.checks.application_record_authoritative_observed, true);
    assert.equal(calls.length, 6);
    assert.equal(calls[0].url, "/api/v1/integrations/acme-dns01/status/dns01-retained-1");
    assert.equal(calls[0].authorization, "Bearer scoped-token-placeholder-readonly-dns01");
    assert.equal(calls[1].url, "/api/v1/integrations/hexshield/capabilities");
    assert.equal(calls[1].authorization, "Bearer scoped-token-placeholder-readonly-app");
    assert.ok(calls.slice(1).every((call) => call.method === "GET"));
    assert.doesNotMatch(JSON.stringify(result.body), /scoped-token-placeholder-readonly-dns01|scoped-token-placeholder-readonly-app|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    if (server?.listening) {
      await new Promise((resolve) => server.close(resolve));
    }
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("HexDNS application-record live QA verifies an existing observed change read-only", async (t) => {
  if (!opensslAvailable()) {
    t.skip("openssl is required for temporary HexDNS live TLS material");
    return;
  }
  const tempRoot = await mkdtemp(join(tmpdir(), "hexshield-hexdns-live-test-"));
  let server;
  try {
    const tokenFile = join(tempRoot, "token");
    const material = await testTlsMaterial(tempRoot);
    await writeFile(tokenFile, "scoped-token-placeholder-existing-change\n", { mode: 0o600 });
    const calls = [];
    server = await startHexDnsManagerFixture(material, calls);
    const result = await runGate(["application-record-live"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.hexshield.test",
      HEXDNS_MANAGER_API_URL: `https://127.0.0.1:${server.address().port}`,
      HEXDNS_SCOPED_TOKEN_FILE: tokenFile,
      HEXDNS_MANAGER_CA_FILE: material.caCert,
      HEXDNS_SCOPES: "hexshield:read,hexshield:application_records:write",
      HEXDNS_APPLICATION_RECORDS_ENABLED: "true",
      HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION: "hexdns-hexshield-application-record-v1",
      HEXDNS_APPLICATION_RECORD_VALUES: "192.0.2.10",
      HEXDNS_APPLICATION_RECORD_CHANGE_ID: "change-live-1",
    });
    assert.equal(result.code, 0, JSON.stringify(result.body));
    assert.equal(result.body.status, "LIVE_HEXDNS_APPLICATION_RECORD_WORKFLOW_VERIFIED");
    assert.equal(result.body.application_record_workflow.existing_change_read_only, true);
    assert.equal(result.body.application_record_workflow.mutation_performed, false);
    assert.equal(result.body.checks.existing_change_read_only, true);
    assert.equal(calls.length, 5);
    assert.ok(calls.every((call) => call.method === "GET"));
    assert.equal(calls[0].url, "/api/v1/integrations/hexshield/capabilities");
    assert.equal(calls[1].url, "/api/v1/integrations/hexshield/application-records/change-live-1?fqdn=app.hexshield.test&recordType=A");
    assert.equal(calls[2].url, "/api/v1/integrations/hexshield/application-records/change-live-1/desired-state?fqdn=app.hexshield.test&recordType=A");
    assert.equal(calls[3].url, "/api/v1/integrations/hexshield/application-records/change-live-1/observed-state?fqdn=app.hexshield.test&recordType=A");
    assert.equal(calls[4].url, "/api/v1/integrations/hexshield/application-records/change-live-1/authoritative-verification?fqdn=app.hexshield.test&recordType=A");
    assert.doesNotMatch(JSON.stringify(result.body), /scoped-token-placeholder-existing-change|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    if (server?.listening) {
      await new Promise((resolve) => server.close(resolve));
    }
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("HexDNS application-record live QA does not treat accepted request as authoritative proof", async (t) => {
  if (!opensslAvailable()) {
    t.skip("openssl is required for temporary HexDNS live TLS material");
    return;
  }
  const tempRoot = await mkdtemp(join(tmpdir(), "hexshield-hexdns-live-test-"));
  let server;
  try {
    const tokenFile = join(tempRoot, "token");
    const material = await testTlsMaterial(tempRoot);
    await writeFile(tokenFile, "scoped-token-placeholder-pending-authoritative\n", { mode: 0o600 });
    server = await startHexDnsManagerFixture(material, [], {
      authoritativeVerification: "pending",
    });
    const result = await runGate(["application-record-live"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.hexshield.test",
      HEXDNS_MANAGER_API_URL: `https://127.0.0.1:${server.address().port}`,
      HEXDNS_SCOPED_TOKEN_FILE: tokenFile,
      HEXDNS_MANAGER_CA_FILE: material.caCert,
      HEXDNS_SCOPES: "hexshield:read,hexshield:application_records:write",
      HEXDNS_APPLICATION_RECORDS_ENABLED: "true",
      HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION: "hexdns-hexshield-application-record-v1",
      HEXDNS_APPLICATION_RECORD_VALUES: "192.0.2.10",
    });

    assert.equal(result.code, 1, JSON.stringify(result.body));
    assert.equal(result.body.status, "FAILED");
    assert.equal(result.body.request_accepted_is_live_proof, false);
    assert.equal(result.body.contains_live_hexdns_evidence, false);
    assert.equal(result.body.authoritative_dns_evidence, false);
    assert.equal(result.body.checks.request_accepted_not_live_proof, true);
    assert.equal(result.body.checks.authoritative_observation_verified, false);
    assert.doesNotMatch(JSON.stringify(result.body), /scoped-token-placeholder-pending-authoritative|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    if (server?.listening) {
      await new Promise((resolve) => server.close(resolve));
    }
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("HexDNS application-record live QA fails before network use without explicit approved RRset", async (t) => {
  if (!opensslAvailable()) {
    t.skip("openssl is required for temporary HexDNS live TLS material");
    return;
  }
  const tempRoot = await mkdtemp(join(tmpdir(), "hexshield-hexdns-live-test-"));
  let server;
  try {
    const tokenFile = join(tempRoot, "token");
    const material = await testTlsMaterial(tempRoot);
    await writeFile(tokenFile, "scoped-token-placeholder-missing-rrset\n", { mode: 0o600 });
    const calls = [];
    server = await startHexDnsManagerFixture(material, calls);
    const result = await runGate(["application-record-live"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.hexshield.test",
      HEXDNS_MANAGER_API_URL: `https://127.0.0.1:${server.address().port}`,
      HEXDNS_SCOPED_TOKEN_FILE: tokenFile,
      HEXDNS_MANAGER_CA_FILE: material.caCert,
      HEXDNS_SCOPES: "hexshield:read,hexshield:application_records:write",
      HEXDNS_APPLICATION_RECORDS_ENABLED: "true",
      HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION: "hexdns-hexshield-application-record-v1",
    });

    assert.equal(result.code, 3);
    assert.equal(result.body.status, "BLOCKED_EXTERNAL");
    assert.equal(result.body.code, "hexdns_application_record_live_input_invalid");
    assert.equal(result.body.contains_live_hexdns_evidence, false);
    assert.equal(calls.length, 0);
    assert.doesNotMatch(JSON.stringify(result.body), /scoped-token-placeholder-missing-rrset|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    if (server?.listening) {
      await new Promise((resolve) => server.close(resolve));
    }
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("HexDNS application-record live QA rejects unsupported contract versions", async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "hexshield-hexdns-live-test-"));
  try {
    const tokenFile = join(tempRoot, "token");
    const caFile = join(tempRoot, "ca.pem");
    await writeFile(tokenFile, "scoped-token-placeholder\n", { mode: 0o600 });
    await writeFile(caFile, "ca-placeholder\n", { mode: 0o644 });
    const result = await runGate(["application-record-live"], {
      HEXDNS_LIVE_TESTS_ENABLED: "true",
      HEXDNS_LIVE_TEST_DOMAIN: "app.hexshield.test",
      HEXDNS_MANAGER_API_URL: "https://hexdns-manager.lab.example.test",
      HEXDNS_SCOPED_TOKEN_FILE: tokenFile,
      HEXDNS_MANAGER_CA_FILE: caFile,
      HEXDNS_SCOPES: "application-records",
      HEXDNS_APPLICATION_RECORDS_ENABLED: "true",
      HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION: "unsupported-contract",
    });
    assert.equal(result.code, 3);
    assert.equal(result.body.status, "BLOCKED_EXTERNAL");
    assert.equal(result.body.expected_contract, "hexdns-hexshield-application-record-v1");
    assert.equal(result.body.supplied_contract, "unsupported-contract");
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

async function runGate(args, env) {
  try {
    const { stdout } = await execFileAsync("node", [scriptPath.pathname, ...args], {
      env: { ...minimalEnv(), ...env },
    });
    return { code: 0, body: JSON.parse(stdout) };
  } catch (error) {
    return { code: error.code, body: JSON.parse(error.stdout) };
  }
}

function minimalEnv() {
  return {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    TMPDIR: process.env.TMPDIR,
  };
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function opensslAvailable() {
  return spawnSync("openssl", ["version"], { stdio: "ignore" }).status === 0;
}

async function testTlsMaterial(dir) {
  const caKey = join(dir, "ca.key");
  const caCert = join(dir, "ca.crt");
  const serverKey = join(dir, "server.key");
  const serverCsr = join(dir, "server.csr");
  const serverCert = join(dir, "server.crt");
  const serverExt = join(dir, "server.ext");
  await writeFile(serverExt, "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n");
  execFileSync("openssl", [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout", caKey,
    "-out", caCert,
    "-subj", "/CN=HexShield HexDNS Test CA",
    "-days", "1",
  ], { stdio: "ignore", timeout: 15000 });
  execFileSync("openssl", [
    "req",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout", serverKey,
    "-out", serverCsr,
    "-subj", "/CN=127.0.0.1",
  ], { stdio: "ignore", timeout: 15000 });
  execFileSync("openssl", [
    "x509",
    "-req",
    "-in", serverCsr,
    "-CA", caCert,
    "-CAkey", caKey,
    "-CAcreateserial",
    "-out", serverCert,
    "-days", "1",
    "-sha256",
    "-extfile", serverExt,
  ], { stdio: "ignore", timeout: 15000 });
  return { serverKey, serverCert, caCert };
}

function startHexDnsManagerFixture(material, calls, options = {}) {
  const server = https.createServer({
    key: readFileSync(material.serverKey),
    cert: readFileSync(material.serverCert),
    minVersion: "TLSv1.3",
  }, fixtureRequestHandler(calls, options));
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

function startHexDnsManagerHttpFixture(calls, options = {}) {
  const server = http.createServer(fixtureRequestHandler(calls, options));
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

function fixtureRequestHandler(calls, options = {}) {
  return (request, response) => {
    calls.push({
      method: request.method,
      url: request.url,
      authorization: request.headers.authorization,
      idempotencyKey: request.headers["idempotency-key"],
      body: null,
    });
    let body = "";
    request.setEncoding("utf8");
    request.on("data", (chunk) => {
      body += chunk;
    });
    request.on("end", () => {
      calls[calls.length - 1].body = body ? JSON.parse(body) : null;
      const payload = responseForFixtureRequest(request, options);
      response.writeHead(payload.status, { "content-type": "application/json" });
      response.end(JSON.stringify(payload.body));
    });
  };
}

function responseForFixtureRequest(request, options = {}) {
  const expectedPrefix = "/api/v1/integrations/hexshield";
  const dns01Prefix = "/api/v1/integrations/acme-dns01";
  const authoritativeVerification = options.authoritativeVerification ?? "observed";
  if (request.method === "GET" && request.url === `${dns01Prefix}/capabilities`) {
    return jsonFixture({
      provider: "hexdns",
      scopes: ["dns01:read", "dns01:present", "dns01:cleanup", "dns01:check"],
      operations: ["capabilities", "present", "check", "cleanup", "cleanupStale"],
      recordTypes: ["TXT"],
      ttl: { min: 30, default: 60, max: 300 },
      supportsCleanupStale: true,
    });
  }
  if (request.method === "POST" && request.url === `${dns01Prefix}/present`) {
    return jsonFixture({
      request_id: request.headers["idempotency-key"],
      intent_id: "dns01-live-present-1",
      status: "intent_recorded",
      propagated: false,
      requestAcceptedIsLiveProof: false,
    }, 202);
  }
  if (request.method === "POST" && request.url === `${dns01Prefix}/check`) {
    return jsonFixture({
      request_id: request.headers["idempotency-key"],
      intent_id: "dns01-live-present-1",
      propagated: true,
      authoritativeVerification: "observed",
      requestAcceptedIsLiveProof: false,
      evidence: {
        source: "independent-authoritative-observer",
      },
    });
  }
  if (request.method === "POST" && request.url === `${dns01Prefix}/cleanup`) {
    return jsonFixture({
      request_id: request.headers["idempotency-key"],
      intent_id: "dns01-live-cleanup-1",
      status: "cleanup_recorded",
      removed: 1,
      requestAcceptedIsLiveProof: false,
    }, 202);
  }
  if (request.method === "GET" && request.url === `${dns01Prefix}/status/dns01-retained-1`) {
    return jsonFixture({
      intentId: "dns01-retained-1",
      zone: "hexshield.test.",
      challengeFQDN: "_acme-challenge.backend.hexshield.test.",
      intentStatus: "cleaned",
      providerStatus: "cleanup_observed",
      agentStatus: "agent_published",
      propagationState: "cleaned",
      authoritativeObserved: true,
      cleanupObserved: true,
      requestAcceptedIsLiveProof: false,
      evidence: {
        independentAuthoritativeObserved: true,
        cleanupAbsenceObserved: true,
      },
    });
  }
  if (request.method === "GET" && request.url === `${expectedPrefix}/capabilities`) {
    return jsonFixture({
      contractVersion: "hexdns-hexshield-application-record-v1",
      product: "HexDNS",
      operations: [
        "GetCapabilities",
        "RequestApplicationRecord",
        "ReleaseApplicationRecord",
        "GetApplicationRecordChange",
        "GetApplicationRecordDesiredState",
        "GetApplicationRecordObservedState",
        "GetAuthoritativeVerification",
      ],
      applicationRecord: {
        completeRRSetRequired: true,
        approvedGatewayVIPRequired: true,
        broadZoneAdministration: false,
      },
      authorization: {
        scopes: ["hexshield:read", "hexshield:application_records:write"],
      },
      truthModel: {
        requestAcceptedIsLiveProof: false,
      },
    });
  }
  if (request.method === "POST" && request.url === `${expectedPrefix}/application-records`) {
    return jsonFixture({
      requestId: "hexdns-live-application-record-live-1",
      changeId: "change-live-1",
      contractVersion: "hexdns-hexshield-application-record-v1",
      zone: "hexshield.test.",
      fqdn: "app.hexshield.test",
      recordType: "A",
      values: ["192.0.2.10"],
      ttl: 60,
      deliveryStatus: "intent_recorded",
      agentStatus: "awaiting_publication",
      authoritativeVerification: "pending",
      auditEvidenceReference: "audit-live-capabilities-1",
    }, 202);
  }
  if (request.method === "GET" && request.url === `${expectedPrefix}/application-records/change-live-1?fqdn=app.hexshield.test&recordType=A`) {
    return jsonFixture({
      changeId: "change-live-1",
      contractVersion: "hexdns-hexshield-application-record-v1",
      zone: "hexshield.test.",
      fqdn: "app.hexshield.test",
      recordType: "A",
      values: ["192.0.2.10"],
      ttl: 60,
      deliveryStatus: "published",
      agentStatus: "published",
      authoritativeVerification,
    });
  }
  if (request.method === "GET" && request.url === `${expectedPrefix}/application-records/change-live-1/desired-state?fqdn=app.hexshield.test&recordType=A`) {
    return jsonFixture({
      changeId: "change-live-1",
      contractVersion: "hexdns-hexshield-application-record-v1",
      desiredGeneration: 7,
      desiredRecordSet: {
        fqdn: "app.hexshield.test",
        recordType: "A",
        values: ["192.0.2.10"],
        ttl: 60,
      },
    });
  }
  if (request.method === "GET" && request.url === `${expectedPrefix}/application-records/change-live-1/observed-state?fqdn=app.hexshield.test&recordType=A`) {
    return jsonFixture({
      changeId: "change-live-1",
      contractVersion: "hexdns-hexshield-application-record-v1",
      observedGeneration: 7,
      observedState: {
        fqdn: "app.hexshield.test",
        recordType: "A",
        values: ["192.0.2.10"],
        ttl: 60,
      },
      authoritativeVerification,
    });
  }
  if (request.method === "GET" && request.url === `${expectedPrefix}/application-records/change-live-1/authoritative-verification?fqdn=app.hexshield.test&recordType=A`) {
    return jsonFixture({
      changeId: "change-live-1",
      contractVersion: "hexdns-hexshield-application-record-v1",
      authoritativeVerification,
      evidenceHash: authoritativeVerification === "observed" ? "a".repeat(64) : null,
    });
  }
  return jsonFixture({ error: "not found" }, 404);
}

function jsonFixture(body, status = 200) {
  return { status, body };
}
