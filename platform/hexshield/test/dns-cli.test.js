import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import assert from "node:assert/strict";

const cli = new URL("../cmd/hexshield/hexshield.js", import.meta.url).pathname;

test("dns capabilities command prints redacted JSON through HexDNS adapter", () => {
  withDnsFixture((fixture) => {
    const result = runHexshield([
      "dns",
      "capabilities",
      "--provider",
      "hexdns",
      "--config",
      fixture.configPath,
      "--mock-response-file",
      fixture.mockResponse({
        provider: "hexdns",
        scopes: ["dns01:read", "dns01:present", "dns01:cleanup", "dns01:check", "dns01:zone:example.test"],
        supported_operations: ["capabilities", "present", "check", "cleanup", "cleanup-stale"],
        record_types: ["TXT"],
        ttl_range: { min: 30, max: 300, default: 60 },
        supports_cleanup_stale: true,
      }),
    ]);

    assert.equal(result.status, 0);
    const body = JSON.parse(result.stdout);
    assert.equal(body.ok, true);
    assert.equal(body.command, "dns capabilities");
    assert.equal(body.provider, "hexdns");
    assert.equal(body.mocked, true);
    assert.ok(body.result.operations.includes("cleanupStale"));
    assertNoSecretOutput(result, fixture);
  });
});

test("dns capabilities command allows explicit lab HTTP transport profile", () => {
  withDnsFixture((fixture) => {
    const result = runHexshield([
      "dns",
      "capabilities",
      "--provider",
      "hexdns",
      "--config",
      fixture.configPath,
      "--environment",
      "lab",
      "--mock-response-file",
      fixture.mockResponse({
        provider: "hexdns",
        scopes: ["dns01:read", "dns01:present", "dns01:cleanup", "dns01:check", "dns01:zone:example.test"],
        supported_operations: ["capabilities", "present", "check", "cleanup", "cleanup-stale"],
        record_types: ["TXT"],
        ttl_range: { min: 30, max: 300, default: 60 },
        supports_cleanup_stale: true,
      }),
    ]);

    assert.equal(result.status, 0);
    const body = JSON.parse(result.stdout);
    assert.equal(body.ok, true);
    assert.equal(body.command, "dns capabilities");
    assertNoSecretOutput(result, fixture);
  }, {
    environment: "lab",
    profile: "dev-local",
    managerApiUrl: "http://host.docker.internal:18080",
    dnsTransportProfile: "dev-local",
    tlsPolicy: {
      min_version: "TLS1.2",
      verify_server_name: true,
      allow_plain_http: true,
    },
  });
});

test("dns present command reads value file and never prints raw value", () => {
  withDnsFixture((fixture) => {
    const result = runHexshield([
      "dns",
      "present",
      "--provider",
      "hexdns",
      "--config",
      fixture.configPath,
      "--zone",
      "example.test",
      "--fqdn",
      "service.example.test",
      "--challenge-fqdn",
      "_acme-challenge.service.example.test",
      "--value-file",
      fixture.valuePath,
      "--ttl",
      "60",
      "--idempotency-key",
      "cli-present-request",
      "--mock-response-file",
      fixture.mockResponse({ status: "created", value: fixture.rawValue }),
    ]);

    assert.equal(result.status, 0);
    const body = JSON.parse(result.stdout);
    assert.equal(body.ok, true);
    assert.equal(body.command, "dns present");
    assert.equal(body.result.operation, "present");
    assert.equal(body.result.hasTxtValue, true);
    assertNoSecretOutput(result, fixture);
  });
});

test("dns check command maps propagated false to predictable exit code", () => {
  withDnsFixture((fixture) => {
    const result = runHexshield([
      "dns",
      "check",
      "--provider",
      "hexdns",
      "--config",
      fixture.configPath,
      "--zone",
      "example.test",
      "--challenge-fqdn",
      "_acme-challenge.service.example.test",
      "--value-file",
      fixture.valuePath,
      "--timeout-seconds",
      "120",
      "--idempotency-key",
      "cli-check-request",
      "--mock-response-file",
      fixture.mockResponse({ propagated: false, expected_value: fixture.rawValue }),
    ]);

    assert.equal(result.status, 3);
    const body = JSON.parse(result.stderr);
    assert.equal(body.ok, false);
    assert.equal(body.command, "dns check");
    assert.equal(body.error.code, "hexdns_dns01_not_propagated");
    assert.equal(body.error.retryable, true);
    assertNoSecretOutput(result, fixture);
  });
});

test("dns cleanup command reports safe conflict errors", () => {
  withDnsFixture((fixture) => {
    const result = runHexshield([
      "dns",
      "cleanup",
      "--provider",
      "hexdns",
      "--config",
      fixture.configPath,
      "--zone",
      "example.test",
      "--challenge-fqdn",
      "_acme-challenge.service.example.test",
      "--value-file",
      fixture.valuePath,
      "--idempotency-key",
      "cli-cleanup-request",
      "--mock-response-file",
      fixture.mockResponse({ status: 409, body: { error: "manual conflict", value: fixture.rawValue } }),
    ]);

    assert.equal(result.status, 1);
    const body = JSON.parse(result.stderr);
    assert.equal(body.ok, false);
    assert.equal(body.command, "dns cleanup");
    assert.equal(body.error.code, "hexdns_conflict");
    assertNoSecretOutput(result, fixture);
  });
});

test("dns cleanup-stale command validates threshold and prints safe success", () => {
  withDnsFixture((fixture) => {
    const invalid = runHexshield([
      "dns",
      "cleanup-stale",
      "--provider",
      "hexdns",
      "--config",
      fixture.configPath,
      "--zone",
      "example.test",
      "--older-than-seconds",
      "299",
      "--mock-response-file",
      fixture.mockResponse({ removed_count: 1 }),
    ]);

    assert.equal(invalid.status, 1);
    assert.match(invalid.stderr, /hexdns_cleanup_stale_threshold_invalid/);
    assertNoSecretOutput(invalid, fixture);

    const valid = runHexshield([
      "dns",
      "cleanup-stale",
      "--provider",
      "hexdns",
      "--config",
      fixture.configPath,
      "--zone",
      "example.test",
      "--older-than-seconds",
      "3600",
      "--idempotency-key",
      "cli-cleanup-stale-request",
      "--mock-response-file",
      fixture.mockResponse({ removed_count: 1 }),
    ]);

    assert.equal(valid.status, 0);
    const body = JSON.parse(valid.stdout);
    assert.equal(body.ok, true);
    assert.equal(body.command, "dns cleanup-stale");
    assert.equal(body.result.removed, 1);
    assertNoSecretOutput(valid, fixture);
  });
});

test("dns app-record diagnostics use dedicated HexDNS contract and redact token material", () => {
  withDnsFixture((fixture) => {
    const capabilities = runHexshield([
      "dns",
      "app-record-capabilities",
      "--provider",
      "hexdns",
      "--config",
      fixture.configPath,
      "--mock-response-file",
      fixture.mockResponse({
        data: {
          product: "HexDNS",
          contractVersion: "hexdns-hexshield-application-record-v1",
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
        },
      }),
    ]);
    const request = runHexshield([
      "dns",
      "app-record-request",
      "--provider",
      "hexdns",
      "--config",
      fixture.configPath,
      "--zone",
      "example.test",
      "--fqdn",
      "app.example.test",
      "--record-type",
      "CNAME",
      "--record-value",
      "gateway-a.example.test",
      "--application-id",
      "app-cli-1",
      "--application-generation",
      "7",
      "--owner",
      "platform",
      "--site",
      "lab",
      "--gateway-cluster",
      "gateway-a",
      "--ttl",
      "60",
      "--idempotency-key",
      "cli-app-record-request",
      "--cname-approved",
      "--mock-response-file",
      fixture.mockResponse({
        data: {
          requestId: "cli-app-record-request",
          changeId: "change-cli-0001",
          contractVersion: "hexdns-hexshield-application-record-v1",
          deliveryStatus: "desired_state_recorded",
          agentStatus: "pending_agent_delivery",
          appliedStatus: "not_applied",
          authoritativeVerification: "not_observed",
          convergenceState: "not_observed",
        },
      }),
    ]);
    const release = runHexshield([
      "dns",
      "app-record-release",
      "--provider",
      "hexdns",
      "--config",
      fixture.configPath,
      "--change-id",
      "change-cli-0001",
      "--zone",
      "example.test",
      "--fqdn",
      "app.example.test",
      "--record-type",
      "CNAME",
      "--record-value",
      "gateway-a.example.test",
      "--application-id",
      "app-cli-1",
      "--application-generation",
      "7",
      "--gateway-cluster",
      "gateway-a",
      "--idempotency-key",
      "cli-app-record-release",
      "--release-reason",
      "operator_diagnostic_release",
      "--mock-response-file",
      fixture.mockResponse({
        data: {
          requestId: "cli-app-record-release",
          changeId: "change-cli-0001",
          contractVersion: "hexdns-hexshield-application-record-v1",
          deliveryStatus: "release_recorded",
          agentStatus: "release_pending",
          appliedStatus: "release_pending",
          authoritativeVerification: "pending",
          convergenceState: "pending",
        },
      }),
    ]);

    assert.equal(capabilities.status, 0);
    assert.equal(request.status, 0);
    assert.equal(release.status, 0);
    const capabilitiesBody = JSON.parse(capabilities.stdout);
    const requestBody = JSON.parse(request.stdout);
    const releaseBody = JSON.parse(release.stdout);
    assert.equal(capabilitiesBody.command, "dns app-record-capabilities");
    assert.equal(capabilitiesBody.contract_version, "hexdns-hexshield-application-record-v1");
    assert.equal(capabilitiesBody.result.applicationRecord.broadZoneAdministration, false);
    assert.equal(requestBody.command, "dns app-record-request");
    assert.equal(requestBody.result.changeId, "change-cli-0001");
    assert.equal(requestBody.result.requestAcceptedIsLiveProof, false);
    assert.equal(requestBody.result.genericRecordCrudSubstituteAllowed, false);
    assert.equal(releaseBody.command, "dns app-record-release");
    assert.equal(releaseBody.result.deliveryStatus, "release_recorded");
    assert.equal(releaseBody.result.genericRecordCrudSubstituteAllowed, false);
    assertNoSecretOutput(capabilities, fixture);
    assertNoSecretOutput(request, fixture);
    assertNoSecretOutput(release, fixture);
  });
});

test("dns app-record authoritative diagnostic does not turn pending into live proof", () => {
  withDnsFixture((fixture) => {
    const pending = runHexshield([
      "dns",
      "app-record-authoritative",
      "--provider",
      "hexdns",
      "--config",
      fixture.configPath,
      "--change-id",
      "change-cli-0001",
      "--fqdn",
      "app.example.test",
      "--record-type",
      "CNAME",
      "--mock-response-file",
      fixture.mockResponse({
        data: {
          changeId: "change-cli-0001",
          contractVersion: "hexdns-hexshield-application-record-v1",
          authoritativeVerification: "pending_authoritative_observation",
          convergenceState: "waiting_authoritative_observation",
        },
      }),
    ]);

    assert.equal(pending.status, 0);
    const body = JSON.parse(pending.stdout);
    assert.equal(body.command, "dns app-record-authoritative");
    assert.equal(body.result.changeId, "change-cli-0001");
    assert.equal(body.result.authoritativeVerification, "pending_authoritative_observation");
    assert.equal(body.result.containsLiveHexDnsEvidence, false);
    assert.equal(body.result.requestAcceptedIsLiveProof, false);
    assertNoSecretOutput(pending, fixture);
  });
});

test("dns command rejects raw value flags", () => {
  withDnsFixture((fixture) => {
    const result = runHexshield([
      "dns",
      "present",
      "--provider",
      "hexdns",
      "--config",
      fixture.configPath,
      "--zone",
      "example.test",
      "--fqdn",
      "service.example.test",
      "--challenge-fqdn",
      "_acme-challenge.service.example.test",
      "--value",
      fixture.rawValue,
    ]);

    assert.equal(result.status, 2);
    assert.match(result.stderr, /value-file/);
    assertNoSecretOutput(result, fixture);
  });
});

function withDnsFixture(run, options = {}) {
  const dir = mkdtempSync(join(tmpdir(), "hexshield-dns-cli-"));
  const rawValue = "cli-dns01-value-fragment";
  const token = "cli-token-fragment";
  const valuePath = join(dir, "dns01-value.txt");
  const tokenPath = join(dir, "hexdns-token.txt");
  const configPath = join(dir, "hexshield.json");
  let mockIndex = 0;

  writeFileSync(valuePath, `${rawValue}\n`, { mode: 0o600 });
  writeFileSync(tokenPath, `${token}\n`, { mode: 0o600 });
  writeFileSync(configPath, JSON.stringify({
    hex_shield: {
      version: "v1alpha1",
      app_id: "dns-cli-test",
      environment: options.environment ?? "prod",
      profile: options.profile ?? "tls-server",
      dns: {
        provider: "hexdns",
        manager_api_url: options.managerApiUrl ?? "https://hexdns-manager.example.test",
        ...(options.dnsTransportProfile ? { transport_profile: options.dnsTransportProfile } : {}),
        auth: {
          type: "service_account_token",
          token_file: tokenPath,
        },
        zones: ["example.test."],
        acme_dns01: {
          ttl_seconds: 60,
          propagation_timeout_seconds: 120,
          cleanup_stale_older_than_seconds: 3600,
        },
      },
      tls_policy: options.tlsPolicy ?? {
        min_version: "TLS1.3",
        verify_server_name: true,
      },
    },
  }), { mode: 0o600 });

  const fixture = {
    rawValue,
    token,
    valuePath,
    tokenPath,
    configPath,
    mockResponse(response) {
      mockIndex += 1;
      const filePath = join(dir, `response-${mockIndex}.json`);
      writeFileSync(filePath, JSON.stringify(response), { mode: 0o600 });
      return filePath;
    },
  };

  try {
    run(fixture);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function runHexshield(args) {
  return spawnSync(process.execPath, [cli, ...args], {
    encoding: "utf8",
  });
}

function assertNoSecretOutput(result, fixture) {
  const output = `${result.stdout}\n${result.stderr}`;
  assert.doesNotMatch(output, new RegExp(fixture.rawValue));
  assert.doesNotMatch(output, new RegExp(fixture.token));
  assert.doesNotMatch(output, /Authorization/i);
}
