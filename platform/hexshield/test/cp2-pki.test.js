import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { readFile as readFileAsync } from "node:fs/promises";
import http from "node:http";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { markCertificateRequestFailed, validateCertificateRequest } from "../internal/control-plane/certificates.js";
import {
  CertificateIssuanceError,
  createCp2Issuer,
  dns01CleanupAuditDetails,
  issueCertificateForRequest,
  issuanceErrorFrom,
  providerIdempotencyKeyPrefix,
  publishGatewayRuntimeArtifacts,
  validateIssuedCertificate,
  writePrivateFile,
} from "../internal/control-plane/pki-issuer.js";
import {
  createHexDnsDns01Provider,
  HexDnsDns01Error,
} from "../internal/integrations/hexdns/dns01.js";
import { buildGatewayServerSecretResponse } from "../services/sds/server.js";

const app = {
  id: "app-1",
  domain: "app.hexshield.test",
  current_generation: 1,
};

test("CP2 gateway certificate request accepts exact application DNS identity", () => {
  const result = validateCertificateRequest({
    app,
    profileId: "gateway-server",
    identity: "app.hexshield.test",
  });

  assert.deepEqual(result, { ok: true });
});

test("CP2 gateway certificate request rejects unsupported profile and IP identity", () => {
  assert.deepEqual(
    validateCertificateRequest({
      app,
      profileId: "client-auth",
      identity: "app.hexshield.test",
    }),
    { ok: false, error: "unsupported certificate profile", code: "certificate_profile_invalid" },
  );

  assert.deepEqual(
    validateCertificateRequest({
      app,
      profileId: "gateway-server",
      identity: "127.0.0.1",
    }),
    { ok: false, error: "identity_id must be a DNS name", code: "certificate_identity_invalid" },
  );
});

test("CP2 gateway certificate request requires identity to match the app domain", () => {
  const result = validateCertificateRequest({
    app,
    profileId: "gateway-server",
    identity: "backend.hexshield.test",
  });

  assert.deepEqual(result, {
    ok: false,
    error: "gateway-server certificate identity must match the application domain",
    code: "certificate_identity_mismatch",
  });
});

test("HexDNS DNS-01 provider rejects HTTP unless explicitly allowed for lab fixture", () => {
  const fixture = createTokenFileFixture();
  try {
    assert.throws(
      () => createHexDnsDns01Provider({ manager_api_url: "http://hexdns-fixture:8081", token_file: fixture.tokenFile }),
      (error) => error instanceof HexDnsDns01Error && error.code === "hexdns_https_required",
    );

    const provider = createHexDnsDns01Provider(
      { manager_api_url: "http://hexdns-fixture:8081", token_file: fixture.tokenFile },
      { allowHttp: true },
    );
    assert.equal(provider.name, "hexdns");
  } finally {
    fixture.cleanup();
  }
});

test("HexDNS DNS-01 provider rejects unsafe Manager API URL components", () => {
  const fixture = createTokenFileFixture();
  try {
    assert.throws(
      () => createHexDnsDns01Provider({ manager_api_url: "https://user:pass@hexdns.example.test", token_file: fixture.tokenFile }),
      (error) => {
        assert.ok(error instanceof HexDnsDns01Error);
        assert.equal(error.code, "hexdns_manager_url_credentials_forbidden");
        assert.doesNotMatch(JSON.stringify(error.toJSON()), /user:pass/);
        return true;
      },
    );

    assert.throws(
      () => createHexDnsDns01Provider({ manager_api_url: "https://hexdns.example.test?token=opaque#dns01", token_file: fixture.tokenFile }),
      (error) => {
        assert.ok(error instanceof HexDnsDns01Error);
        assert.equal(error.code, "hexdns_manager_url_query_fragment_forbidden");
        assert.doesNotMatch(JSON.stringify(error.toJSON()), /token=opaque|dns01/);
        return true;
      },
    );
  } finally {
    fixture.cleanup();
  }
});

test("HexDNS DNS-01 provider requires scoped credentials", () => {
  assert.throws(
    () => createHexDnsDns01Provider({ manager_api_url: "https://hexdns.example.test" }),
    (error) => error instanceof HexDnsDns01Error && error.code === "hexdns_token_file_required",
  );
});

test("HexDNS DNS-01 provider rejects inline scoped tokens", () => {
  assert.throws(
    () => createHexDnsDns01Provider({ manager_api_url: "https://hexdns.example.test", token: "token-cp2" }),
    (error) => {
      assert.equal(error.code, "hexdns_inline_token_forbidden");
      assert.equal(error.details.rawTokenAccepted, false);
      assert.equal(error.details.tokenFileRequired, true);
      assert.doesNotMatch(JSON.stringify(error), /token-cp2/);
      return true;
    },
  );
});

test("CP2 DNS-01 idempotency keys are scoped to the active issuance attempt", () => {
  const request = { id: "backend-server-d40ade2375b5e483" };

  assert.equal(
    providerIdempotencyKeyPrefix({ issuanceId: "issuance-a" }, request),
    "cp2:backend-server-d40ade2375b5e483:issuance-a",
  );
  assert.equal(
    providerIdempotencyKeyPrefix({ issuanceId: "issuance-b" }, request),
    "cp2:backend-server-d40ade2375b5e483:issuance-b",
  );
  assert.equal(
    providerIdempotencyKeyPrefix({ workerContext: { idempotencyKey: "event-1:certificate.issue:req-1", attempt: 2 } }, request),
    "cp2:event-1:certificate.issue:req-1:attempt-2",
  );
});

test("HexDNS DNS-01 provider token files require protected custody before read", async () => {
  const directory = mkdtempSync(join(tmpdir(), "hexshield-hexdns-dns01-token-"));
  try {
    const tokenFile = join(directory, "token");
    const tokenLink = join(directory, "token-link");
    writeFileSync(tokenFile, "token-cp2-file", { mode: 0o600 });
    chmodSync(tokenFile, 0o644);

    assert.throws(
      () => createHexDnsDns01Provider({
        manager_api_url: "https://hexdns.example.test",
        token_file: tokenFile,
      }),
      (error) => {
        assert.equal(error.code, "hexdns_material_file_permissions_too_broad");
        assert.equal(error.details.kind, "scoped_token");
        assert.equal(error.details.protectedMaterial, true);
        assert.doesNotMatch(JSON.stringify(error), /token-cp2-file/);
        assert.doesNotMatch(JSON.stringify(error), new RegExp(escapeRegExp(tokenFile)));
        return true;
      },
    );

    chmodSync(tokenFile, 0o600);
    symlinkSync(tokenFile, tokenLink);
    assert.throws(
      () => createHexDnsDns01Provider({
        manager_api_url: "https://hexdns.example.test",
        token_file: tokenLink,
      }),
      (error) => {
        assert.equal(error.code, "hexdns_material_file_symlink_forbidden");
        assert.doesNotMatch(JSON.stringify(error), new RegExp(escapeRegExp(tokenFile)));
        assert.doesNotMatch(JSON.stringify(error), new RegExp(escapeRegExp(tokenLink)));
        return true;
      },
    );

    const calls = [];
    const provider = createHexDnsDns01Provider({
      manager_api_url: "https://hexdns.example.test",
      token_file: tokenFile,
    }, {
      fetchImpl: async (request) => {
        calls.push(request);
        return {
          statusCode: 200,
          body: { scopes: ["dns01"], recordTypes: ["TXT"], ttl: { min: 30, max: 300 } },
        };
      },
    });

    await provider.capabilities();

    assert.equal(calls[0].headers.authorization, "Bearer token-cp2-file");
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
});

test("HexDNS DNS-01 provider supports optional Manager API mTLS material", async () => {
  const directory = mkdtempSync(join(tmpdir(), "hexshield-hexdns-dns01-mtls-"));
  const clientKey = "cp2-mtls-client-key-material";
  const clientCert = "-----BEGIN CERTIFICATE-----\ncp2-mtls-client-cert\n-----END CERTIFICATE-----";
  const ca = "-----BEGIN CERTIFICATE-----\ncp2-mtls-ca\n-----END CERTIFICATE-----";
  try {
    const tokenFile = join(directory, "token");
    const caFile = join(directory, "manager-ca.pem");
    const clientCertFile = join(directory, "client.crt");
    const clientKeyFile = join(directory, "client.key");
    writeFileSync(tokenFile, "token-cp2", { mode: 0o600 });
    writeFileSync(caFile, ca, { mode: 0o644 });
    writeFileSync(clientCertFile, clientCert, { mode: 0o644 });
    writeFileSync(clientKeyFile, clientKey, { mode: 0o600 });
    chmodSync(tokenFile, 0o600);
    chmodSync(caFile, 0o644);
    chmodSync(clientCertFile, 0o644);
    chmodSync(clientKeyFile, 0o600);

    assert.throws(
      () => createHexDnsDns01Provider({
        manager_api_url: "https://hexdns.example.test",
        token_file: tokenFile,
        client_cert_file: clientCertFile,
      }),
      (error) => {
        assert.equal(error.code, "hexdns_mtls_config_incomplete");
        assert.equal(error.details.clientCertificateConfigured, true);
        assert.equal(error.details.clientKeyConfigured, false);
        return true;
      },
    );

    const provider = createHexDnsDns01Provider({
      manager_api_url: "https://hexdns.example.test",
      token_file: tokenFile,
      ca_file: caFile,
      client_cert_file: clientCertFile,
      client_key_file: clientKeyFile,
    }, {
      fetchImpl: async () => ({
        statusCode: 500,
        body: {
          token: "token-cp2",
          key: clientKey,
          certificate: clientCert,
        },
      }),
    });

    await assert.rejects(
      provider.capabilities(),
      (error) => {
        const serialized = JSON.stringify(error);
        assert.doesNotMatch(serialized, /cp2-mtls-client-key-material/);
        assert.doesNotMatch(serialized, /cp2-mtls-client-cert/);
        assert.doesNotMatch(serialized, /token-cp2/);
        return true;
      },
    );
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
});

test("HexDNS DNS-01 provider redacts sensitive TXT values from failure details", async () => {
  const proof = "cp2-sensitive-proof-value";
  const fixture = createTokenFileFixture();
  try {
    const provider = createHexDnsDns01Provider(
      { manager_api_url: "https://hexdns.example.test", token_file: fixture.tokenFile },
      {
        fetchImpl: async () => ({
          statusCode: 500,
          body: {
            error: "manager unavailable",
            attempted_value: proof,
          },
        }),
      },
    );

    await assert.rejects(
      provider.present({
        zone: "hexshield.test",
        fqdn: "app.hexshield.test",
        challengeFqdn: "_acme-challenge.app.hexshield.test",
        value: proof,
        ttl: 60,
        idempotencyKey: "cp2-present",
      }),
      (error) => {
        const body = JSON.stringify(error);
        assert.equal(error.code, "hexdns_manager_request_failed");
        assert.doesNotMatch(body, new RegExp(proof));
        return true;
      },
    );
  } finally {
    fixture.cleanup();
  }
});

test("HexDNS DNS-01 provider bounds unresponsive Manager API requests", async () => {
  const fixture = createTokenFileFixture("timeout-token-cp2");
  const server = await startHangingHttpServer();
  try {
    const provider = createHexDnsDns01Provider({
      manager_api_url: server.url,
      request_timeout_ms: 100,
      token_file: fixture.tokenFile,
    }, { allowHttp: true });

    await assert.rejects(
      provider.capabilities(),
      (error) => {
        assert.ok(error instanceof HexDnsDns01Error);
        assert.equal(error.code, "hexdns_manager_request_failed");
        assert.equal(error.operation, "capabilities");
        assert.equal(error.retryable, true);
        assert.match(error.details.error, /timed out/);
        assert.doesNotMatch(JSON.stringify(error.toJSON()), /timeout-token-cp2|Authorization|Bearer/i);
        return true;
      },
    );
  } finally {
    await server.close();
    fixture.cleanup();
  }
});

test("HexDNS DNS-01 provider maps managed-zone change-set rejection to an external gate", async () => {
  const rawValue = "dns01-managed-zone-value-fragment";
  const fixture = createTokenFileFixture();
  try {
    const provider = createHexDnsDns01Provider(
      { manager_api_url: "https://hexdns.example.test", token_file: fixture.tokenFile },
      {
        fetchImpl: async () => ({
          statusCode: 409,
          body: {
            data: null,
            errors: [{
              code: "ZONE_CHANGE_SET_REQUIRED",
              message: "zone is managed by the change-set concurrency path and rejects the legacy ACME mutation lane",
            }],
            attempted_value: rawValue,
          },
        }),
      },
    );

    await assert.rejects(
      provider.present({
        zone: "hexmon.internal",
        fqdn: "dns.hexmon.internal",
        challengeFqdn: "_acme-challenge.dns.hexmon.internal",
        value: rawValue,
        ttl: 60,
        idempotencyKey: "cp2-managed-zone-present",
      }),
      (error) => {
        assert.equal(error.code, "hexdns_dns01_zone_change_set_required");
        assert.equal(error.status, 409);
        assert.equal(error.retryable, false);
        assert.equal(error.details.managerCode, "ZONE_CHANGE_SET_REQUIRED");
        assert.equal(error.details.externalGate, "hexdns_dns01_change_set_publication_required");
        assert.equal(error.details.blockedExternal, true);
        assert.doesNotMatch(JSON.stringify(error.toJSON()), /dns01-managed-zone-value-fragment/);
        return true;
      },
    );
  } finally {
    fixture.cleanup();
  }
});

test("HexDNS DNS-01 provider preflights zone-specific change-set blockers", async () => {
  const fixture = createTokenFileFixture();
  const calls = [];
  try {
    const provider = createHexDnsDns01Provider(
      { manager_api_url: "https://hexdns.example.test", token_file: fixture.tokenFile },
      {
        fetchImpl: async (request) => {
          calls.push(request);
          return {
            statusCode: 200,
            body: {
              data: {
                provider: "hexdns",
                permissions: ["dns01:read", "dns01:present", "dns01:cleanup", "dns01:check"],
                allowedZoneScopes: ["dns01:zone:hexmon.internal."],
                allowedRecordType: "TXT",
                ttl: { min: 30, default: 60, max: 300 },
                status: "zone_change_set_required",
                mutationPath: "zone-change-set-required",
                blockingRequirements: ["zone_change_set_mutation_lane"],
              },
            },
          };
        },
      },
    );

    await assert.rejects(
      provider.capabilities({ zone: "hexmon.internal" }),
      (error) => {
        assert.equal(error.code, "hexdns_dns01_zone_change_set_required");
        assert.equal(error.operation, "capabilities");
        assert.equal(error.details.managerCode, "ZONE_CHANGE_SET_REQUIRED");
        assert.equal(error.details.externalGate, "hexdns_dns01_change_set_publication_required");
        assert.equal(error.details.blockedExternal, true);
        return true;
      },
    );

    assert.equal(calls[0].path, "/capabilities?zone=hexmon.internal.");
  } finally {
    fixture.cleanup();
  }
});

test("HexDNS DNS-01 provider polls Agent intent status before authoritative check", async () => {
  const rawValue = "cp2-dns01-agent-present-value-fragment";
  const fixture = createTokenFileFixture();
  const calls = [];
  const sleeps = [];
  try {
    const provider = createHexDnsDns01Provider(
      { manager_api_url: "https://hexdns.example.test", token_file: fixture.tokenFile },
      {
        checkRetryDelayMs: 1,
        fetchImpl: async (request) => {
          calls.push(request);
          if (request.path === "/present") {
            return {
              statusCode: 202,
              body: {
                data: {
                  intentId: "dns01-intent-cp2-present",
                  status: "awaiting_agent_publication",
                  providerStatus: "intent_recorded",
                  propagationState: "awaiting_agent_publication",
                  value: rawValue,
                },
              },
            };
          }
          if (request.path === "/status/dns01-intent-cp2-present" && calls.filter((call) => call.path.startsWith("/status/")).length === 1) {
            return {
              statusCode: 200,
              body: {
                data: {
                  intentId: "dns01-intent-cp2-present",
                  intentStatus: "queued",
                  providerStatus: "intent_recorded",
                  propagationState: "awaiting_agent_publication",
                  retryable: true,
                  value: rawValue,
                },
              },
            };
          }
          return {
            statusCode: 200,
            body: {
              data: {
                intentId: "dns01-intent-cp2-present",
                intentStatus: "observation_pending",
                providerStatus: "agent_applied",
                agentStatus: "agent_applied",
                propagationState: "awaiting_authoritative_observation",
                authoritativeObservationPending: true,
                retryable: true,
                value: rawValue,
              },
            },
          };
        },
        sleep: async (ms) => sleeps.push(ms),
      },
    );

    const result = await provider.present({
      zone: "hexmon.internal",
      fqdn: "dns.hexmon.internal",
      challengeFqdn: "_acme-challenge.dns.hexmon.internal",
      value: rawValue,
      ttl: 60,
      idempotencyKey: "cp2-agent-present",
    });

    assert.equal(result.intentId, "dns01-intent-cp2-present");
    assert.equal(result.intentStatus, "observation_pending");
    assert.equal(result.providerStatus, "agent_applied");
    assert.equal(result.agentStatus, "agent_applied");
    assert.equal(result.propagationState, "awaiting_authoritative_observation");
    assert.equal(result.statusPollAttempts, 2);
    assert.equal(result.authoritativeObservationPending, true);
    assert.equal(result.agentPublicationPending, true);
    assert.equal(result.containsLiveHexDnsEvidence, false);
    assert.deepEqual(sleeps, [1]);
    assert.deepEqual(calls.map((call) => call.path), [
      "/present",
      "/status/dns01-intent-cp2-present",
      "/status/dns01-intent-cp2-present",
    ]);
    assert.doesNotMatch(JSON.stringify(result), /cp2-dns01-agent-present-value-fragment/);
  } finally {
    fixture.cleanup();
  }
});

test("HexDNS DNS-01 provider fails closed when Agent intent id is missing", async () => {
  const rawValue = "cp2-dns01-agent-missing-intent-value-fragment";
  const fixture = createTokenFileFixture();
  try {
    const provider = createHexDnsDns01Provider(
      { manager_api_url: "https://hexdns.example.test", token_file: fixture.tokenFile },
      {
        fetchImpl: async () => ({
          statusCode: 202,
          body: {
            data: {
              status: "awaiting_agent_publication",
              providerStatus: "intent_recorded",
              value: rawValue,
            },
          },
        }),
      },
    );

    await assert.rejects(
      provider.present({
        zone: "hexmon.internal",
        fqdn: "dns.hexmon.internal",
        challengeFqdn: "_acme-challenge.dns.hexmon.internal",
        value: rawValue,
        ttl: 60,
        idempotencyKey: "cp2-agent-present-missing-id",
      }),
      (error) => {
        assert.equal(error.code, "hexdns_dns01_intent_id_missing");
        assert.equal(error.operation, "present");
        assert.equal(error.retryable, false);
        assert.doesNotMatch(JSON.stringify(error.toJSON()), /cp2-dns01-agent-missing-intent-value-fragment/);
        return true;
      },
    );
  } finally {
    fixture.cleanup();
  }
});

test("HexDNS DNS-01 provider returns typed redacted Agent intent timeout", async () => {
  const rawValue = "cp2-dns01-agent-timeout-value-fragment";
  const fixture = createTokenFileFixture();
  try {
    const provider = createHexDnsDns01Provider(
      { manager_api_url: "https://hexdns.example.test", token_file: fixture.tokenFile },
      {
        checkRetryDelayMs: 1,
        checkMaxAttempts: 2,
        fetchImpl: async (request) => {
          if (request.path === "/present") {
            return {
              statusCode: 202,
              body: {
                data: {
                  intentId: "dns01-intent-cp2-timeout",
                  status: "awaiting_agent_publication",
                  providerStatus: "intent_recorded",
                  value: rawValue,
                },
              },
            };
          }
          return {
            statusCode: 200,
            body: {
              data: {
                intentId: "dns01-intent-cp2-timeout",
                intentStatus: "queued",
                providerStatus: "intent_recorded",
                propagationState: "awaiting_agent_publication",
                retryable: true,
                value: rawValue,
              },
            },
          };
        },
        sleep: async () => {},
      },
    );

    await assert.rejects(
      provider.present({
        zone: "hexmon.internal",
        fqdn: "dns.hexmon.internal",
        challengeFqdn: "_acme-challenge.dns.hexmon.internal",
        value: rawValue,
        ttl: 60,
        idempotencyKey: "cp2-agent-present-timeout",
      }),
      (error) => {
        assert.equal(error.code, "hexdns_dns01_intent_not_ready");
        assert.equal(error.operation, "status");
        assert.equal(error.retryable, true);
        assert.equal(error.details.attempts, 2);
        assert.equal(error.details.status.intentStatus, "queued");
        assert.doesNotMatch(JSON.stringify(error.toJSON()), /cp2-dns01-agent-timeout-value-fragment/);
        return true;
      },
    );
  } finally {
    fixture.cleanup();
  }
});

test("HexDNS DNS-01 provider polls Agent cleanup intent and records absence proof", async () => {
  const rawValue = "cp2-dns01-agent-cleanup-value-fragment";
  const fixture = createTokenFileFixture();
  const calls = [];
  try {
    const provider = createHexDnsDns01Provider(
      { manager_api_url: "https://hexdns.example.test", token_file: fixture.tokenFile },
      {
        checkRetryDelayMs: 1,
        fetchImpl: async (request) => {
          calls.push(request);
          if (request.path === "/cleanup" && calls.filter((call) => call.path === "/cleanup").length === 1) {
            return {
              statusCode: 202,
              body: {
                data: {
                  intentId: "dns01-intent-cp2-cleanup",
                  providerStatus: "cleanup_intent_recorded",
                  propagationState: "awaiting_agent_cleanup",
                  value: rawValue,
                },
              },
            };
          }
          if (request.path === "/status/dns01-intent-cp2-cleanup") {
            return {
              statusCode: 200,
              body: {
                data: {
                  intentId: "dns01-intent-cp2-cleanup",
                  intentStatus: "cleanup_delivered",
                  providerStatus: "cleanup_agent_applied",
                  agentStatus: "cleanup_agent_applied",
                  propagationState: "awaiting_cleanup_observation",
                  cleanupObservationPending: true,
                  retryable: true,
                  value: rawValue,
                },
              },
            };
          }
          return {
            statusCode: 200,
            body: {
              data: {
                intentId: "dns01-intent-cp2-cleanup",
                intentStatus: "cleaned",
                providerStatus: "cleanup_observed",
                agentStatus: "cleaned",
                propagationState: "cleaned",
                cleanupObserved: true,
                removed: 1,
                value: rawValue,
              },
            },
          };
        },
        sleep: async () => {},
      },
    );

    const result = await provider.cleanup({
      zone: "hexmon.internal",
      challengeFqdn: "_acme-challenge.dns.hexmon.internal",
      value: rawValue,
      idempotencyKey: "cp2-agent-cleanup",
    });

    assert.equal(result.intentId, "dns01-intent-cp2-cleanup");
    assert.equal(result.intentStatus, "cleanup_delivered");
    assert.equal(result.providerStatus, "cleanup_observed");
    assert.equal(result.cleanupObserved, true);
    assert.equal(result.cleanupPending, false);
    assert.equal(result.removed, 1);
    assert.equal(result.requestId, "cp2-agent-cleanup:observe");
    assert.deepEqual(calls.map((call) => call.path), [
      "/cleanup",
      "/status/dns01-intent-cp2-cleanup",
      "/cleanup",
    ]);
    assert.equal(calls[2].headers["idempotency-key"], "cp2-agent-cleanup:observe");
    assert.equal(calls[2].body.value, rawValue);
    assert.doesNotMatch(JSON.stringify(result), /cp2-dns01-agent-cleanup-value-fragment/);
  } finally {
    fixture.cleanup();
  }
});

test("HexDNS DNS-01 provider returns typed redacted Agent cleanup timeout", async () => {
  const rawValue = "cp2-dns01-agent-cleanup-timeout-value-fragment";
  const fixture = createTokenFileFixture();
  try {
    const provider = createHexDnsDns01Provider(
      { manager_api_url: "https://hexdns.example.test", token_file: fixture.tokenFile },
      {
        checkRetryDelayMs: 1,
        checkMaxAttempts: 2,
        fetchImpl: async (request) => {
          if (request.path === "/cleanup") {
            return {
              statusCode: 202,
              body: {
                data: {
                  intentId: "dns01-intent-cp2-cleanup-timeout",
                  providerStatus: "cleanup_intent_recorded",
                  propagationState: "awaiting_agent_cleanup",
                  value: rawValue,
                },
              },
            };
          }
          return {
            statusCode: 200,
            body: {
              data: {
                intentId: "dns01-intent-cp2-cleanup-timeout",
                intentStatus: "cleanup_desired",
                providerStatus: "cleanup_intent_recorded",
                propagationState: "awaiting_agent_cleanup",
                retryable: true,
                value: rawValue,
              },
            },
          };
        },
        sleep: async () => {},
      },
    );

    await assert.rejects(
      provider.cleanup({
        zone: "hexmon.internal",
        challengeFqdn: "_acme-challenge.dns.hexmon.internal",
        value: rawValue,
        idempotencyKey: "cp2-agent-cleanup-timeout",
      }),
      (error) => {
        assert.equal(error.code, "hexdns_dns01_cleanup_intent_not_ready");
        assert.equal(error.operation, "status");
        assert.equal(error.retryable, true);
        assert.equal(error.details.attempts, 2);
        assert.equal(error.details.status.intentStatus, "cleanup_desired");
        assert.doesNotMatch(JSON.stringify(error.toJSON()), /cp2-dns01-agent-cleanup-timeout-value-fragment/);
        return true;
      },
    );
  } finally {
    fixture.cleanup();
  }
});

test("HexDNS DNS-01 provider retries check until authoritative propagation", async () => {
  const rawValue = "cp2-dns01-retry-value-fragment";
  const fixture = createTokenFileFixture();
  const calls = [];
  const sleeps = [];
  try {
    const provider = createHexDnsDns01Provider(
      { manager_api_url: "https://hexdns.example.test", token_file: fixture.tokenFile },
      {
        checkRetryDelayMs: 1,
        fetchImpl: async (request) => {
          calls.push(request);
          return {
            statusCode: 200,
            body: { data: { propagated: calls.length >= 3, expected_value: rawValue } },
          };
        },
        sleep: async (ms) => sleeps.push(ms),
      },
    );

    const result = await provider.check({
      zone: "hexmon.internal",
      challengeFqdn: "_acme-challenge.dns.hexmon.internal",
      expectedValue: rawValue,
      timeoutSeconds: 120,
      idempotencyKey: "cp2-check-retry",
    });

    assert.equal(result.propagated, true);
    assert.equal(result.attempts, 3);
    assert.deepEqual(sleeps, [1, 1]);
    assert.equal(calls.length, 3);
    for (const call of calls) {
      assert.equal(call.path, "/check");
      assert.equal(call.body.zone, "hexmon.internal.");
      assert.equal(call.body.challenge_fqdn, "_acme-challenge.dns.hexmon.internal.");
      assert.equal(call.body.expected_value, rawValue);
      assert.equal(call.body.request_id, "cp2-check-retry");
      assert.ok(call.body.timeout_seconds > 0);
      assert.ok(call.body.timeout_seconds <= 120);
    }
    assert.doesNotMatch(JSON.stringify(result), /cp2-dns01-retry-value-fragment/);
  } finally {
    fixture.cleanup();
  }
});

test("HexDNS DNS-01 provider returns typed redacted check timeout", async () => {
  const rawValue = "cp2-dns01-timeout-value-fragment";
  const fixture = createTokenFileFixture();
  try {
    const provider = createHexDnsDns01Provider(
      { manager_api_url: "https://hexdns.example.test", token_file: fixture.tokenFile },
      {
        checkRetryDelayMs: 1,
        checkMaxAttempts: 2,
        fetchImpl: async () => ({
          statusCode: 200,
          body: { data: { propagated: false, expected_value: rawValue } },
        }),
        sleep: async () => {},
      },
    );

    await assert.rejects(
      provider.check({
        zone: "hexmon.internal",
        challengeFqdn: "_acme-challenge.dns.hexmon.internal",
        expectedValue: rawValue,
        timeoutSeconds: 120,
        idempotencyKey: "cp2-check-timeout",
      }),
      (error) => {
        assert.equal(error.code, "hexdns_dns01_not_propagated");
        assert.equal(error.operation, "check");
        assert.equal(error.retryable, true);
        assert.equal(error.details.attempts, 2);
        assert.equal(error.details.propagated, false);
        assert.doesNotMatch(JSON.stringify(error.toJSON()), /cp2-dns01-timeout-value-fragment/);
        return true;
      },
    );
  } finally {
    fixture.cleanup();
  }
});

test("certificate failure records redacted activation evidence", async () => {
  const client = createCertificateFailureFakeClient();

  await markCertificateRequestFailed(client, "cert-request-failed-001", {
    code: "hexdns_dns01_zone_change_set_required",
    reason: "certificate issuance failed",
    retryable: false,
    details: {
      managerCode: "ZONE_CHANGE_SET_REQUIRED",
      externalGate: "hexdns_dns01_change_set_publication_required",
      blockedExternal: true,
      body: { attempted_value: "raw-dns01-activation-value" },
    },
  });

  assert.equal(client.activationEvents.length, 1);
  assert.equal(client.activationEvents[0].event_type, "certificate_failed");
  assert.equal(client.activationEvents[0].status, "FAILED");
  assert.equal(client.activationEvents[0].application_id, "app-activation-failure");
  assert.equal(client.activationEvents[0].generation, 3);
  assert.equal(client.activationEvents[0].evidence.failure.code, "hexdns_dns01_zone_change_set_required");
  assert.equal(client.activationEvents[0].evidence.failure.manager_code, "ZONE_CHANGE_SET_REQUIRED");
  assert.equal(client.activationEvents[0].evidence.failure.external_gate, "hexdns_dns01_change_set_publication_required");
  assert.equal(client.activationEvents[0].evidence.raw_dns01_value_returned, false);
  assert.equal(client.activationEvents[0].evidence.raw_private_key_returned, false);
  assert.doesNotMatch(JSON.stringify(client.activationEvents), /raw-dns01-activation-value|Authorization|Bearer|PRIVATE KEY/i);
});

test("HexDNS DNS-01 provider rejects invalid Manager API request timeouts", () => {
  const fixture = createTokenFileFixture();
  try {
    assert.throws(
      () => createHexDnsDns01Provider({
        manager_api_url: "https://hexdns.example.test",
        request_timeout_ms: 99,
        token_file: fixture.tokenFile,
      }),
      (error) => {
        assert.ok(error instanceof HexDnsDns01Error);
        assert.equal(error.code, "hexdns_request_timeout_invalid");
        assert.equal(error.operation, "configure");
        return true;
      },
    );
  } finally {
    fixture.cleanup();
  }
});

test("CP2 issuer rejects inline HexDNS DNS-01 scoped tokens", () => {
  assert.throws(
    () => createCp2Issuer({
      acmeDirectoryUrl: "https://step-ca.hexshield.test/acme/acme/directory",
      trustBundlePath: "/tmp/root_ca.crt",
      hexdnsManagerUrl: "https://hexdns-manager.hexshield.test",
      hexdnsToken: "token-cp2",
      artifactRoot: "/var/lib/hexshield/pki",
      zone: "hexshield.test",
    },
    ),
    (error) => {
      assert.equal(error.code, "hexdns_inline_token_forbidden");
      assert.equal(error.details.rawTokenAccepted, false);
      assert.doesNotMatch(JSON.stringify(error), /token-cp2/);
      return true;
    },
  );
});

test("CP2 issuer configuration fails closed when required endpoints are missing", () => {
  assert.throws(
    () => createCp2Issuer({}),
    (error) => error instanceof CertificateIssuanceError && error.code === "certificate_issuer_config_missing",
  );
});

test("CP2 issuer skips certificate requests cancelled after application removal", async () => {
  const queried = [];
  const pool = {
    async query(sql, params = []) {
      queried.push({ sql, params });
      if (sql.includes("FROM certificate_requests cr")) {
        return {
          rowCount: 1,
          rows: [{
            id: "cert-request-cancelled-001",
            application_id: "app-cancelled-001",
            application_domain: "app.hexshield.test",
            profile_id: "gateway-server",
            identity_id: "app.hexshield.test",
            status: "CANCELLED_APPLICATION_REMOVED",
          }],
        };
      }
      throw new Error(`unexpected cancelled request query: ${sql}`);
    },
    async connect() {
      throw new Error("cancelled request must not start issuance transaction");
    },
  };

  const result = await issueCertificateForRequest(pool, "cert-request-cancelled-001", {});

  assert.deepEqual(result, {
    ok: false,
    mode: "cp2-real-stepca-dns01",
    skipped: true,
    reason: "certificate_request_not_issuable",
    request_status: "CANCELLED_APPLICATION_REMOVED",
  });
  assert.equal(queried.length, 1);
  assert.match(queried[0].sql, /FROM certificate_requests cr/);
  assert.doesNotMatch(JSON.stringify({ result, queried }), /PRIVATE KEY|Authorization|Bearer|client_secret|password/i);
});

test("CP2 issuer wraps dependency failures with stable redacted public errors", () => {
  const rawDnsValue = "cp2-raw-dns01-value-fragment";
  const dependencyError = new Error(`${"Bearer"} cp2-dependency-token failed while publishing value=${rawDnsValue}`);
  dependencyError.code = "ECONNRESET";

  const wrapped = issuanceErrorFrom(dependencyError, {
    knownSensitiveValues: [rawDnsValue, "cp2-dependency-token"],
    cleanupResult: { ok: false, error: `value=${rawDnsValue}` },
  });

  assert.equal(wrapped instanceof CertificateIssuanceError, true);
  assert.equal(wrapped.code, "ECONNRESET");
  assert.equal(wrapped.message, "certificate issuance failed");
  assert.equal(wrapped.retryable, true);
  assert.match(wrapped.details.error, /Bearer \[REDACTED\]/);
  assert.doesNotMatch(JSON.stringify(wrapped), /cp2-raw-dns01-value-fragment|cp2-dependency-token/i);
});

test("CP2 issuer preserves typed HexDNS external gates without raw DNS-01 values", () => {
  const rawDnsValue = "cp2-external-gate-dns01-value-fragment";
  const dependencyError = new Error(`manager rejected value=${rawDnsValue}`);
  dependencyError.code = "hexdns_dns01_zone_change_set_required";
  dependencyError.details = {
    managerCode: "ZONE_CHANGE_SET_REQUIRED",
    externalGate: "hexdns_dns01_change_set_publication_required",
    blockedExternal: true,
  };

  const wrapped = issuanceErrorFrom(dependencyError, {
    knownSensitiveValues: [rawDnsValue],
  });

  assert.equal(wrapped.code, "hexdns_dns01_zone_change_set_required");
  assert.equal(wrapped.details.managerCode, "ZONE_CHANGE_SET_REQUIRED");
  assert.equal(wrapped.details.externalGate, "hexdns_dns01_change_set_publication_required");
  assert.equal(wrapped.details.blockedExternal, true);
  assert.doesNotMatch(JSON.stringify(wrapped), /cp2-external-gate-dns01-value-fragment/i);
});

test("CP2 issuer preserves retryable HexDNS Agent intent waits", () => {
  const rawDnsValue = "cp2-agent-wait-dns01-value-fragment";
  const dependencyError = new Error(`Agent publication intent was not ready for value=${rawDnsValue}`);
  dependencyError.code = "hexdns_dns01_intent_not_ready";
  dependencyError.retryable = true;
  dependencyError.details = {
    status: {
      intentStatus: "recorded",
      providerStatus: "intent_recorded",
      propagationState: "awaiting_agent_publication",
    },
  };

  const wrapped = issuanceErrorFrom(dependencyError, {
    knownSensitiveValues: [rawDnsValue],
  });

  assert.equal(wrapped.code, "hexdns_dns01_intent_not_ready");
  assert.equal(wrapped.retryable, true);
  assert.doesNotMatch(JSON.stringify(wrapped), /cp2-agent-wait-dns01-value-fragment/i);
});

test("CP2 DNS-01 cleanup audit details record only safe status fields", () => {
  const rawDnsValue = "cp2-cleanup-raw-dns01-value-fragment";
  const complete = dns01CleanupAuditDetails({
    ok: true,
    provider: "hexdns",
    operation: "cleanup",
    removed: 1,
    requestId: "cp2-cleanup-request",
    value: rawDnsValue,
  });
  const pending = dns01CleanupAuditDetails({
    ok: false,
    provider: "hexdns",
    operation: "cleanup",
    removed: 0,
    error: `value=${rawDnsValue}`,
  });
  const missing = dns01CleanupAuditDetails(null);

  assert.deepEqual(complete, {
    attempted: true,
    status: "CLEANUP_COMPLETE",
    removed_count: 1,
    provider: "hexdns",
    operation: "cleanup",
    request_id_present: true,
    raw_dns01_value_recorded: false,
  });
  assert.equal(pending.status, "CLEANUP_PENDING");
  assert.equal(pending.request_id_present, false);
  assert.equal(pending.raw_dns01_value_recorded, false);
  assert.equal(missing.status, "NOT_ATTEMPTED");
  assert.doesNotMatch(JSON.stringify({ complete, pending, missing }), /cp2-cleanup-raw-dns01-value-fragment|value=/i);
});

test("CP2 issuer runtime artifact owner must be complete and non-root", () => {
  const fixture = createTokenFileFixture();
  const baseConfig = {
    acmeDirectoryUrl: "https://step-ca.hexshield.test/acme/acme/directory",
    trustBundlePath: "/tmp/root_ca.crt",
    hexdnsManagerUrl: "https://hexdns-manager.hexshield.test",
    hexdnsTokenFile: fixture.tokenFile,
    artifactRoot: "/var/lib/hexshield/pki",
    zone: "hexshield.test",
  };

  try {
    assert.doesNotThrow(() => createCp2Issuer({
      ...baseConfig,
      runtimeOwnerUid: "101",
      runtimeOwnerGid: "101",
    }));

    assert.throws(
      () => createCp2Issuer({ ...baseConfig, runtimeOwnerUid: "101" }),
      (error) => error instanceof CertificateIssuanceError && error.code === "runtime_artifact_owner_incomplete",
    );

    assert.throws(
      () => createCp2Issuer({ ...baseConfig, runtimeOwnerUid: "0", runtimeOwnerGid: "0" }),
      (error) => error instanceof CertificateIssuanceError && error.code === "runtime_artifact_owner_root_forbidden",
    );
  } finally {
    fixture.cleanup();
  }
});

test("CP2 certificate validation rejects a missing CA response certificate", () => {
  assert.throws(
    () => validateIssuedCertificate({
      certificatePem: "",
      privateKeyPem: "not-a-key",
      trustBundle: "",
      identity: "app.hexshield.test",
    }),
    (error) => error instanceof CertificateIssuanceError && error.code === "certificate_missing",
  );
});

test("CP2 certificate validation requires a complete path to the configured trust anchor", (t) => {
  if (!opensslAvailable()) {
    t.skip("openssl is unavailable for disposable certificate hierarchy generation");
    return;
  }

  const fixtureRoot = mkdtempSync(join(tmpdir(), "hexshield-cp2-chain-"));
  t.after(() => rmSync(fixtureRoot, { force: true, recursive: true }));
  const trusted = createCertificateHierarchy(join(fixtureRoot, "trusted"), "Trusted");
  const rogue = createCertificateHierarchy(join(fixtureRoot, "rogue"), "Rogue");

  const valid = validateIssuedCertificate({
    certificatePem: `${trusted.leafCertificatePem}\n${trusted.intermediateCertificatePem}`,
    privateKeyPem: trusted.leafPrivateKeyPem,
    trustBundle: trusted.rootCertificatePem,
    identity: "app.hexshield.test",
  });
  assert.deepEqual(valid.sans, ["app.hexshield.test"]);

  assert.throws(
    () => validateIssuedCertificate({
      certificatePem: `${rogue.leafCertificatePem}\n${rogue.intermediateCertificatePem}`,
      privateKeyPem: rogue.leafPrivateKeyPem,
      trustBundle: trusted.rootCertificatePem,
      identity: "app.hexshield.test",
    }),
    (error) => {
      assert.equal(error instanceof CertificateIssuanceError, true);
      assert.equal(error.code, "certificate_validation_failed");
      assert.deepEqual(error.details.issues, ["certificate_chain_untrusted"]);
      return true;
    },
  );
});

test("CP2 protected private-key writes replace atomically with mode 0600 and clean failed temporary files", async (t) => {
  const directory = mkdtempSync(join(tmpdir(), "hexshield-cp2-private-file-"));
  t.after(() => rmSync(directory, { force: true, recursive: true }));
  const keyPath = join(directory, "gateway.key");
  writeFileSync(keyPath, "previous-value\n", { mode: 0o600 });
  const previousInode = statSync(keyPath).ino;

  await writePrivateFile(keyPath, "replacement-value\n");

  assert.equal(readFileSync(keyPath, "utf8"), "replacement-value\n");
  assert.equal(statSync(keyPath).mode & 0o777, 0o600);
  assert.notEqual(statSync(keyPath).ino, previousInode);
  assert.deepEqual(privateFileTemps(directory), []);

  await assert.rejects(writePrivateFile(keyPath, Symbol("invalid-file-data")), {
    code: "ERR_INVALID_ARG_TYPE",
  });
  assert.equal(readFileSync(keyPath, "utf8"), "replacement-value\n");
  assert.deepEqual(privateFileTemps(directory), []);
});

test("CP2 runtime artifact publication works with an existing read-only live parent", async (t) => {
  const artifactRoot = mkdtempSync(join(tmpdir(), "hexshield-cp2-runtime-artifacts-"));
  t.after(() => {
    chmodSync(join(artifactRoot, "live"), 0o700);
    rmSync(artifactRoot, { force: true, recursive: true });
  });
  const liveRoot = join(artifactRoot, "live");
  const identityDir = join(liveRoot, "app.hexshield.test");
  mkdirSync(identityDir, { recursive: true, mode: 0o700 });
  chmodSync(liveRoot, 0o555);

  const result = await publishGatewayRuntimeArtifacts({
    artifactRoot,
  }, "app.hexshield.test", {
    artifactName: "gateway-server",
    keyPem: "test-private-key\n",
    certificatePem: "test-certificate\n",
  });

  assert.match(result.keyPath, /\/\.generations\/gateway-server-[^/]+\/gateway-server\.key$/);
  assert.match(result.certificatePath, /\/\.generations\/gateway-server-[^/]+\/gateway-server\.crt$/);
  assert.equal(result.compatibilityKeyPath, join(identityDir, "gateway-server.key"));
  assert.equal(result.compatibilityCertificatePath, join(identityDir, "gateway-server.crt"));
  assert.equal(result.manifestPath, join(identityDir, "gateway-server.current.json"));
  assert.equal(readFileSync(result.keyPath, "utf8"), "test-private-key\n");
  assert.equal(readFileSync(result.certificatePath, "utf8"), "test-certificate\n");
  assert.equal(readFileSync(result.compatibilityKeyPath, "utf8"), "test-private-key\n");
  assert.equal(readFileSync(result.compatibilityCertificatePath, "utf8"), "test-certificate\n");
  assert.equal(statSync(result.keyPath).mode & 0o777, 0o600);
  assert.equal(statSync(result.certificatePath).mode & 0o777, 0o644);
  const manifest = JSON.parse(readFileSync(result.manifestPath, "utf8"));
  assert.equal(manifest.kind, "hexshield-runtime-artifact-manifest");
  assert.equal(manifest.identity, "app.hexshield.test");
  assert.equal(manifest.artifact_name, "gateway-server");
  assert.equal(manifest.certificate_path, result.certificatePath);
  assert.equal(manifest.key_path, result.keyPath);
  assert.equal(manifest.private_key_bytes_recorded, false);
  assert.match(manifest.certificate_sha256, /^[a-f0-9]{64}$/);
  assert.match(manifest.key_reference_sha256, /^[a-f0-9]{64}$/);
  assert.match(manifest.manifest_digest, /^[a-f0-9]{64}$/);
  assert.equal(JSON.stringify(manifest).includes("test-private-key"), false);
});

test("CP2 runtime artifact publication preserves prior live set when staging fails before promotion", async (t) => {
  const artifactRoot = mkdtempSync(join(tmpdir(), "hexshield-cp2-runtime-artifacts-fail-"));
  t.after(() => rmSync(artifactRoot, { force: true, recursive: true }));
  const identityDir = join(artifactRoot, "live", "app.hexshield.test");
  mkdirSync(identityDir, { recursive: true, mode: 0o700 });
  const keyPath = join(identityDir, "gateway-server.key");
  const certificatePath = join(identityDir, "gateway-server.crt");
  writeFileSync(keyPath, "previous-private-key\n", { mode: 0o600 });
  writeFileSync(certificatePath, "previous-certificate\n", { mode: 0o644 });
  const previousKeyInode = statSync(keyPath).ino;
  const previousCertificateInode = statSync(certificatePath).ino;

  await assert.rejects(
    publishGatewayRuntimeArtifacts({
      artifactRoot,
      publishHooks: {
        beforePromote() {
          throw Object.assign(new Error("simulated publication stop before promotion"), {
            code: "simulated_publish_stop",
          });
        },
      },
    }, "app.hexshield.test", {
      artifactName: "gateway-server",
      keyPem: "replacement-private-key\n",
      certificatePem: "replacement-certificate\n",
    }),
    /simulated publication stop before promotion/,
  );

  assert.equal(readFileSync(keyPath, "utf8"), "previous-private-key\n");
  assert.equal(readFileSync(certificatePath, "utf8"), "previous-certificate\n");
  assert.equal(statSync(keyPath).ino, previousKeyInode);
  assert.equal(statSync(certificatePath).ino, previousCertificateInode);
  assert.equal(statSync(keyPath).mode & 0o777, 0o600);
  assert.equal(statSync(certificatePath).mode & 0o777, 0o644);
  assert.deepEqual(publishTemps(identityDir), []);
});

test("CP2 runtime artifact manifest remains old-or-new when crash happens after generation promotion", async (t) => {
  const artifactRoot = mkdtempSync(join(tmpdir(), "hexshield-cp2-runtime-artifacts-crash-"));
  t.after(() => rmSync(artifactRoot, { force: true, recursive: true }));
  const identityDir = join(artifactRoot, "live", "app.hexshield.test");
  mkdirSync(identityDir, { recursive: true, mode: 0o700 });

  const first = await publishGatewayRuntimeArtifacts({
    artifactRoot,
  }, "app.hexshield.test", {
    artifactName: "gateway-server",
    keyPem: "old-private-key\n",
    certificatePem: "old-certificate\n",
  });
  const oldManifest = JSON.parse(readFileSync(first.manifestPath, "utf8"));
  const oldKeyPath = oldManifest.key_path;
  const oldCertificatePath = oldManifest.certificate_path;
  const compatibilityKeyPath = join(identityDir, "gateway-server.key");
  const compatibilityCertificatePath = join(identityDir, "gateway-server.crt");
  const previousCompatibilityKeyInode = statSync(compatibilityKeyPath).ino;
  const previousCompatibilityCertificateInode = statSync(compatibilityCertificatePath).ino;

  await assert.rejects(
    publishGatewayRuntimeArtifacts({
      artifactRoot,
      publishHooks: {
        afterGenerationPromote() {
          throw Object.assign(new Error("simulated crash after generation promotion"), {
            code: "simulated_after_generation_promote",
          });
        },
      },
    }, "app.hexshield.test", {
      artifactName: "gateway-server",
      keyPem: "new-private-key\n",
      certificatePem: "new-certificate\n",
    }),
    /simulated crash after generation promotion/,
  );

  const currentManifest = JSON.parse(readFileSync(first.manifestPath, "utf8"));
  assert.equal(currentManifest.generation_id, oldManifest.generation_id);
  assert.equal(currentManifest.key_path, oldKeyPath);
  assert.equal(currentManifest.certificate_path, oldCertificatePath);
  assert.equal(readFileSync(currentManifest.key_path, "utf8"), "old-private-key\n");
  assert.equal(readFileSync(currentManifest.certificate_path, "utf8"), "old-certificate\n");
  assert.equal(readFileSync(compatibilityKeyPath, "utf8"), "old-private-key\n");
  assert.equal(readFileSync(compatibilityCertificatePath, "utf8"), "old-certificate\n");
  assert.equal(statSync(compatibilityKeyPath).ino, previousCompatibilityKeyInode);
  assert.equal(statSync(compatibilityCertificatePath).ino, previousCompatibilityCertificateInode);
});

test("CP2 runtime artifact compatibility files are removed after manifest-pointer rotation", async (t) => {
  const artifactRoot = realpathSync(mkdtempSync(join(tmpdir(), "hexshield-cp2-runtime-artifacts-compat-crash-")));
  t.after(() => rmSync(artifactRoot, { force: true, recursive: true }));
  const identityDir = join(artifactRoot, "live", "app.hexshield.test");

  const first = await publishGatewayRuntimeArtifacts({
    artifactRoot,
  }, "app.hexshield.test", {
    artifactName: "gateway-server",
    keyPem: "old-private-key\n",
    certificatePem: "old-certificate\n",
  });
  const firstManifest = JSON.parse(readFileSync(first.manifestPath, "utf8"));

  const second = await publishGatewayRuntimeArtifacts({
    artifactRoot,
  }, "app.hexshield.test", {
    artifactName: "gateway-server",
    keyPem: "new-private-key\n",
    certificatePem: "new-certificate\n",
  });

  const currentManifest = JSON.parse(readFileSync(second.manifestPath, "utf8"));
  const compatibilityKeyPath = join(identityDir, "gateway-server.key");
  const compatibilityCertificatePath = join(identityDir, "gateway-server.crt");

  assert.notEqual(currentManifest.generation_id, firstManifest.generation_id);
  assert.equal(currentManifest.selection_pointer_authoritative, true);
  assert.equal(currentManifest.compatibility_artifacts_authoritative, false);
  assert.equal(readFileSync(currentManifest.key_path, "utf8"), "new-private-key\n");
  assert.equal(readFileSync(currentManifest.certificate_path, "utf8"), "new-certificate\n");
  assert.throws(() => readFileSync(compatibilityCertificatePath, "utf8"), /ENOENT/);
  assert.throws(() => readFileSync(compatibilityKeyPath, "utf8"), /ENOENT/);
  assert.deepEqual(second.compatibilityStatus, {
    ok: true,
    code: "compatibility_artifacts_removed_current_manifest_authoritative",
    compatibility_artifacts_authoritative: false,
    current_manifest_authoritative: true,
  });
  assert.doesNotMatch(JSON.stringify(second.compatibilityStatus), /old-private-key|new-private-key|BEGIN [A-Z ]*PRIVATE KEY/);

  const sdsResponse = await buildGatewayServerSecretResponse({
    manifestPath: second.manifestPath,
    certPath: compatibilityCertificatePath,
    keyPath: compatibilityKeyPath,
    allowedRoot: artifactRoot,
    validateFiles: false,
  });
  const secretBytes = sdsResponse.resources[0].value.toString("utf8");

  assert.match(secretBytes, new RegExp(escapeRegExp(currentManifest.certificate_path)));
  assert.match(secretBytes, new RegExp(escapeRegExp(currentManifest.key_path)));
  assert.doesNotMatch(secretBytes, new RegExp(escapeRegExp(compatibilityCertificatePath)));
  assert.doesNotMatch(secretBytes, new RegExp(escapeRegExp(compatibilityKeyPath)));
});

test("CP2 runtime artifact manifest readers observe only coherent old-or-new generations", async (t) => {
  const artifactRoot = realpathSync(mkdtempSync(join(tmpdir(), "hexshield-cp2-runtime-artifacts-concurrent-")));
  t.after(() => rmSync(artifactRoot, { force: true, recursive: true }));

  const first = await publishGatewayRuntimeArtifacts({
    artifactRoot,
  }, "app.hexshield.test", {
    artifactName: "gateway-server",
    keyPem: "old-private-key\n",
    certificatePem: "old-certificate\n",
  });
  const firstManifest = JSON.parse(readFileSync(first.manifestPath, "utf8"));
  const observations = [];

  async function observeCurrentSet() {
    const manifest = JSON.parse(await readFileAsync(first.manifestPath, "utf8"));
    const [certificate, key] = await Promise.all([
      readFileAsync(manifest.certificate_path, "utf8"),
      readFileAsync(manifest.key_path, "utf8"),
    ]);
    observations.push({
      generationId: manifest.generation_id,
      certificatePath: manifest.certificate_path,
      keyPath: manifest.key_path,
      certificate,
      key,
      manifestJson: JSON.stringify(manifest),
    });
  }

  let stopReaders = false;
  const readers = Array.from({ length: 12 }, async () => {
    while (!stopReaders) {
      await observeCurrentSet();
      await new Promise((resolve) => setImmediate(resolve));
    }
  });

  const second = await publishGatewayRuntimeArtifacts({
    artifactRoot,
    publishHooks: {
      async afterCurrentManifestPromote() {
        await Promise.all(Array.from({ length: 24 }, () => observeCurrentSet()));
      },
    },
  }, "app.hexshield.test", {
    artifactName: "gateway-server",
    keyPem: "new-private-key\n",
    certificatePem: "new-certificate\n",
  });
  stopReaders = true;
  await Promise.all(readers);
  await Promise.all(Array.from({ length: 24 }, () => observeCurrentSet()));

  assert.ok(observations.length >= 48);
  assert.ok(observations.some((observation) => observation.generationId === firstManifest.generation_id));
  assert.ok(observations.some((observation) => observation.generationId === second.generationId));

  for (const observation of observations) {
    assert.doesNotMatch(observation.manifestJson, /old-private-key|new-private-key|BEGIN [A-Z ]*PRIVATE KEY/);
    if (observation.generationId === firstManifest.generation_id) {
      assert.equal(observation.certificatePath, firstManifest.certificate_path);
      assert.equal(observation.keyPath, firstManifest.key_path);
      assert.equal(observation.certificate, "old-certificate\n");
      assert.equal(observation.key, "old-private-key\n");
      continue;
    }
    if (observation.generationId === second.generationId) {
      assert.equal(observation.certificatePath, second.certificatePath);
      assert.equal(observation.keyPath, second.keyPath);
      assert.equal(observation.certificate, "new-certificate\n");
      assert.equal(observation.key, "new-private-key\n");
      continue;
    }
    assert.fail(`unexpected runtime artifact generation observed: ${observation.generationId}`);
  }
});

function opensslAvailable() {
  return spawnSync("openssl", ["version"], { stdio: "ignore" }).status === 0;
}

function createCertificateHierarchy(directory, label) {
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const rootKey = join(directory, "root.key");
  const rootCertificate = join(directory, "root.crt");
  const intermediateKey = join(directory, "intermediate.key");
  const intermediateCsr = join(directory, "intermediate.csr");
  const intermediateCertificate = join(directory, "intermediate.crt");
  const intermediateExtensions = join(directory, "intermediate.ext");
  const leafKey = join(directory, "leaf.key");
  const leafCsr = join(directory, "leaf.csr");
  const leafCertificate = join(directory, "leaf.crt");
  const leafExtensions = join(directory, "leaf.ext");

  writeFileSync(intermediateExtensions, [
    "basicConstraints=critical,CA:TRUE,pathlen:0",
    "keyUsage=critical,keyCertSign,cRLSign",
    "subjectKeyIdentifier=hash",
    "authorityKeyIdentifier=keyid,issuer",
    "",
  ].join("\n"));
  writeFileSync(leafExtensions, [
    "basicConstraints=critical,CA:FALSE",
    "keyUsage=critical,digitalSignature,keyEncipherment",
    "extendedKeyUsage=serverAuth",
    "subjectAltName=DNS:app.hexshield.test",
    "",
  ].join("\n"));

  runOpenSsl([
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", rootKey,
    "-out", rootCertificate,
    "-days", "2",
    "-subj", `/CN=${label} Root`,
    "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
  ], directory);
  runOpenSsl([
    "req", "-new", "-newkey", "rsa:2048", "-nodes",
    "-keyout", intermediateKey,
    "-out", intermediateCsr,
    "-subj", `/CN=${label} Intermediate`,
  ], directory);
  runOpenSsl([
    "x509", "-req",
    "-in", intermediateCsr,
    "-CA", rootCertificate,
    "-CAkey", rootKey,
    "-CAcreateserial",
    "-out", intermediateCertificate,
    "-days", "2",
    "-extfile", intermediateExtensions,
  ], directory);
  runOpenSsl([
    "req", "-new", "-newkey", "rsa:2048", "-nodes",
    "-keyout", leafKey,
    "-out", leafCsr,
    "-subj", "/CN=app.hexshield.test",
  ], directory);
  runOpenSsl([
    "x509", "-req",
    "-in", leafCsr,
    "-CA", intermediateCertificate,
    "-CAkey", intermediateKey,
    "-CAcreateserial",
    "-out", leafCertificate,
    "-days", "2",
    "-extfile", leafExtensions,
  ], directory);

  return {
    rootCertificatePem: readFileSync(rootCertificate, "utf8"),
    intermediateCertificatePem: readFileSync(intermediateCertificate, "utf8"),
    leafCertificatePem: readFileSync(leafCertificate, "utf8"),
    leafPrivateKeyPem: readFileSync(leafKey, "utf8"),
  };
}

function runOpenSsl(args, cwd) {
  execFileSync("openssl", args, { cwd, stdio: "ignore", timeout: 15000 });
}

function privateFileTemps(directory) {
  return readdirSync(directory).filter((name) => name.startsWith(".gateway.key.") && name.endsWith(".tmp"));
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function createTokenFileFixture(contents = "token-cp2") {
  const directory = mkdtempSync(join(tmpdir(), "hexshield-hexdns-dns01-fixture-"));
  const tokenFile = join(directory, "token");
  writeFileSync(tokenFile, contents, { mode: 0o600 });
  chmodSync(tokenFile, 0o600);
  return {
    directory,
    tokenFile,
    cleanup: () => rmSync(directory, { force: true, recursive: true }),
  };
}

function createCertificateFailureFakeClient() {
  const client = {
    activationEvents: [],
    async query(sql, params = []) {
      if (sql.includes("UPDATE certificate_requests") && sql.includes("RETURNING")) {
        return {
          rowCount: 1,
          rows: [{
            id: params[0],
            application_id: "app-activation-failure",
            application_generation: 3,
            profile_id: "gateway-server",
            identity_id: "dns.hexmon.internal",
            correlation_id: "certificate-failure-correlation",
          }],
        };
      }
      if (sql.includes("INSERT INTO application_activation_events")) {
        client.activationEvents.push({
          application_id: params[0],
          generation: params[1],
          event_type: "certificate_failed",
          status: "FAILED",
          evidence: params[2],
          correlation_id: params[3],
        });
        return { rowCount: 1, rows: [] };
      }
      throw new Error(`unexpected certificate failure query: ${sql}`);
    },
  };
  return client;
}

async function startHangingHttpServer() {
  const server = http.createServer(() => {});
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });
  const address = server.address();
  return {
    url: `http://127.0.0.1:${address.port}`,
    close: () => new Promise((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    }),
  };
}

function publishTemps(directory) {
  const direct = readdirSync(directory).filter((name) => name.startsWith(".publish-gateway-server."));
  const generations = join(directory, ".generations");
  let stagedGenerations = [];
  try {
    stagedGenerations = readdirSync(generations).filter((name) => name.startsWith(".publish-gateway-server."));
  } catch {
    stagedGenerations = [];
  }
  return [...direct, ...stagedGenerations];
}
