import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import {
  HexDnsAdapterError,
  HEXDNS_BASE_PATH,
  createHexDnsProvider,
  validateHexDnsConfig,
} from "../internal/dns/hexdns/client.js";

test("HexDNS config validates Manager API HTTPS and DNS-01 settings", () => {
  const valid = validateHexDnsConfig(makeConfig());

  assert.equal(valid.valid, true);
  assert.equal(valid.config.managerApiUrl, "https://hexdns-manager.example.test");
  assert.equal(valid.config.auth.token, undefined);
  assert.equal(valid.config.auth.tokenFile, "/hexshield/secrets/hexdns-dns01-token");
  assert.deepEqual(valid.config.zones, ["example.test"]);

  const inlineProductionToken = validateHexDnsConfig(makeConfig({
    auth: {
      type: "service_account_token",
      token: "raw-token-fragment",
    },
  }));

  assert.equal(inlineProductionToken.valid, false);
  assertIssueCode(inlineProductionToken, "inline_token_forbidden");
  assertIssueCode(inlineProductionToken, "token_file_required");

  const invalidHttp = validateHexDnsConfig(makeConfig({
    manager_api_url: "http://hexdns-manager.example.test",
  }));

  assert.equal(invalidHttp.valid, false);
  assertIssueCode(invalidHttp, "production_http_forbidden");

  const credentialedUrl = validateHexDnsConfig(makeConfig({
    manager_api_url: "https://user:pass@hexdns-manager.example.test",
  }));
  assert.equal(credentialedUrl.valid, false);
  assertIssueCode(credentialedUrl, "manager_api_url_credentials_forbidden");
  assert.doesNotMatch(JSON.stringify(credentialedUrl.issues), /user:pass/);

  const queryFragmentUrl = validateHexDnsConfig(makeConfig({
    manager_api_url: "https://hexdns-manager.example.test?token=opaque#dns01",
  }));
  assert.equal(queryFragmentUrl.valid, false);
  assertIssueCode(queryFragmentUrl, "manager_api_url_query_fragment_forbidden");
  assert.doesNotMatch(JSON.stringify(queryFragmentUrl.issues), /token=opaque|dns01/);

  const labHttp = validateHexDnsConfig(makeConfig({
    environment: "lab",
    manager_api_url: "http://host.docker.internal:18080",
    transport_profile: "dev-local",
  }));

  assert.equal(labHttp.valid, true);
  assert.equal(labHttp.config.transport.profile, "dev-local");

  const labHttpNonlocal = validateHexDnsConfig(makeConfig({
    environment: "lab",
    manager_api_url: "http://hexdns-manager.lab.internal:8080",
    transport_profile: "lab-http-nonlocal",
  }));

  assert.equal(labHttpNonlocal.valid, true);
  assert.equal(labHttpNonlocal.config.transport.requestedProfile, "lab-http-nonlocal");
  assert.equal(labHttpNonlocal.config.transport.profile, "dev-local");

  const productionLabProfileHttp = validateHexDnsConfig(makeConfig({
    environment: "prod",
    manager_api_url: "http://host.docker.internal:18080",
    transport_profile: "dev-local",
  }));

  assert.equal(productionLabProfileHttp.valid, false);
  assertIssueCode(productionLabProfileHttp, "production_http_forbidden");

  const productionLabHttpNonlocal = validateHexDnsConfig(makeConfig({
    environment: "prod",
    manager_api_url: "http://hexdns-manager.lab.internal:8080",
    transport_profile: "lab-http-nonlocal",
  }));

  assert.equal(productionLabHttpNonlocal.valid, false);
  assertIssueCode(productionLabHttpNonlocal, "lab_http_transport_profile_lab_only");

  const invalidTtl = validateHexDnsConfig(makeConfig({
    acme_dns01: {
      ttl_seconds: 301,
    },
  }));

  assert.equal(invalidTtl.valid, false);
  assertIssueCode(invalidTtl, "ttl_invalid");

  const invalidRequestTimeout = validateHexDnsConfig(makeConfig({
    request_timeout_ms: 99,
  }));

  assert.equal(invalidRequestTimeout.valid, false);
  assertIssueCode(invalidRequestTimeout, "request_timeout_invalid");
});

test("capabilities uses the HexDNS Manager API contract path", async () => {
  const fetcher = createMockFetch([
    jsonResponse({
      provider: "hexdns",
      scopes: ["dns01:read", "dns01:present", "dns01:cleanup", "dns01:check", "dns01:zone:example.test"],
      supported_operations: ["capabilities", "present", "check", "cleanup", "cleanup-stale"],
      record_types: ["TXT"],
      ttl_range: { min: 30, max: 300, default: 60 },
      supports_cleanup_stale: true,
    }),
  ]);
  const provider = createTestHexDnsProvider(makeConfig(), { fetchImpl: fetcher });
  const capabilities = await provider.capabilities();

  assert.equal(capabilities.provider, "hexdns");
  assert.ok(capabilities.scopes.includes("dns01"));
  assert.ok(capabilities.scopes.includes("dns01:present"));
  assert.ok(capabilities.operations.includes("cleanupStale"));
  assert.deepEqual(capabilities.recordTypes, ["TXT"]);
  assert.equal(fetcher.calls[0].url, `https://hexdns-manager.example.test${HEXDNS_BASE_PATH}/capabilities`);
  assert.equal(fetcher.calls[0].options.method, "GET");
  assert.equal(fetcher.calls[0].options.headers.authorization, "Bearer test-token-fragment");
});

test("present sends contract payload with idempotency and redacts result", async () => {
  const rawValue = "dns01-present-value-fragment";
  const fetcher = createMockFetch([
    jsonResponse({ status: "created", value: rawValue }),
  ]);
  const provider = createTestHexDnsProvider(makeConfig(), { fetchImpl: fetcher });
  const result = await provider.present({
    zone: "example.test.",
    fqdn: "service.example.test.",
    challengeFqdn: "_acme-challenge.service.example.test.",
    value: rawValue,
    ttl: 60,
    idempotencyKey: "present-request-id",
  });

  const body = JSON.parse(fetcher.calls[0].options.body);
  assert.equal(fetcher.calls[0].url, `https://hexdns-manager.example.test${HEXDNS_BASE_PATH}/present`);
  assert.equal(fetcher.calls[0].options.method, "POST");
  assert.equal(fetcher.calls[0].options.headers["Idempotency-Key"], "present-request-id");
  assert.equal(body.zone, "example.test.");
  assert.equal(body.fqdn, "service.example.test.");
  assert.equal(body.challenge_fqdn, "_acme-challenge.service.example.test.");
  assert.equal(body.value, rawValue);
  assert.equal(body.request_id, "present-request-id");
  assert.equal(result.operation, "present");
  assert.equal(result.hasTxtValue, true);
  assert.doesNotMatch(JSON.stringify(result), /dns01-present-value-fragment/);
});

test("present accepts durable Agent intent responses without treating them as live DNS proof", async () => {
  const rawValue = "dns01-agent-intent-value-fragment";
  const fetcher = createMockFetch([
    jsonResponse({
      status: "awaiting_agent_publication",
      providerStatus: "intent_recorded",
      publicationState: "awaiting_agent_publication",
      value: rawValue,
    }, { status: 202 }),
  ]);
  const provider = createTestHexDnsProvider(makeConfig(), { fetchImpl: fetcher });

  const result = await provider.present({
    zone: "example.test.",
    fqdn: "service.example.test.",
    challengeFqdn: "_acme-challenge.service.example.test.",
    value: rawValue,
    ttl: 60,
    idempotencyKey: "agent-intent-request-id",
  });

  assert.equal(result.operation, "present");
  assert.equal(result.status, "awaiting_agent_publication");
  assert.equal(result.providerStatus, "intent_recorded");
  assert.equal(result.agentPublicationPending, true);
  assert.equal(result.containsLiveHexDnsEvidence, false);
  assert.doesNotMatch(JSON.stringify(result), /dns01-agent-intent-value-fragment/);
});

test("check treats propagated false as a failed self-check with redaction", async () => {
  const rawValue = "dns01-check-value-fragment";
  const fetcher = createMockFetch([
    jsonResponse({ propagated: false, expected_value: rawValue }),
  ]);
  const provider = createTestHexDnsProvider(makeConfig(), {
    fetchImpl: fetcher,
    checkMaxAttempts: 1,
  });

  await assert.rejects(
    () => provider.check({
      zone: "example.test",
      challengeFqdn: "_acme-challenge.service.example.test",
      expectedValue: rawValue,
      timeoutSeconds: 120,
      idempotencyKey: "check-request-id",
    }),
    (error) => {
      assert.ok(error instanceof HexDnsAdapterError);
      assert.equal(error.code, "hexdns_dns01_not_propagated");
      assert.equal(error.retryable, true);
      assert.doesNotMatch(JSON.stringify(error.toJSON()), /dns01-check-value-fragment/);
      return true;
    },
  );

  const body = JSON.parse(fetcher.calls[0].options.body);
  assert.equal(fetcher.calls[0].url, `https://hexdns-manager.example.test${HEXDNS_BASE_PATH}/check`);
  assert.equal(body.expected_value, rawValue);
  assert.equal(body.timeout_seconds, 120);
});

test("check retries until propagated without mutating outbound challenge value", async () => {
  const rawValue = "dns01-retry-value-fragment";
  const fetcher = createMockFetch([
    jsonResponse({ propagated: false, expected_value: rawValue }),
    jsonResponse({ propagated: false, expected_value: rawValue }),
    jsonResponse({ propagated: true, expected_value: rawValue }),
  ]);
  const sleeps = [];
  const provider = createTestHexDnsProvider(makeConfig(), {
    fetchImpl: fetcher,
    checkRetryDelayMs: 1,
    sleep: async (ms) => sleeps.push(ms),
  });

  const result = await provider.check({
    zone: "example.test.",
    challengeFqdn: "_acme-challenge.service.example.test.",
    expectedValue: rawValue,
    timeoutSeconds: 120,
    idempotencyKey: "retry-check-request-id",
  });

  assert.equal(result.propagated, true);
  assert.equal(result.attempts, 3);
  assert.deepEqual(sleeps, [1, 1]);
  assert.equal(fetcher.calls.length, 3);
  for (const call of fetcher.calls) {
    const body = JSON.parse(call.options.body);
    assert.equal(call.url, `https://hexdns-manager.example.test${HEXDNS_BASE_PATH}/check`);
    assert.equal(body.zone, "example.test.");
    assert.equal(body.challenge_fqdn, "_acme-challenge.service.example.test.");
    assert.equal(body.expected_value, rawValue);
    assert.equal(body.request_id, "retry-check-request-id");
    assert.ok(body.timeout_seconds > 0);
    assert.ok(body.timeout_seconds <= 120);
  }
  assert.doesNotMatch(JSON.stringify(result), /dns01-retry-value-fragment/);
});

test("check accepts wrapped HexDNS Manager API response data", async () => {
  const rawValue = "dns01-wrapped-value-fragment";
  const fetcher = createMockFetch([
    jsonResponse({
      data: {
        propagated: true,
        expected_value: rawValue,
        status: "propagated",
      },
      meta: {
        requestId: "manager-request-id",
      },
    }),
  ]);
  const provider = createTestHexDnsProvider(makeConfig(), { fetchImpl: fetcher });

  const result = await provider.check({
    zone: "example.test",
    challengeFqdn: "_acme-challenge.service.example.test",
    expectedValue: rawValue,
    timeoutSeconds: 120,
    idempotencyKey: "wrapped-check-request-id",
  });

  assert.equal(result.propagated, true);
  assert.equal(result.attempts, 1);
  assert.equal(result.status, "propagated");
  assert.doesNotMatch(JSON.stringify(result), /dns01-wrapped-value-fragment/);
  assert.equal(JSON.parse(fetcher.calls[0].options.body).expected_value, rawValue);
});

test("check retry timeout returns typed redacted propagation error", async () => {
  const rawValue = "dns01-timeout-value-fragment";
  const fetcher = createMockFetch([
    jsonResponse({ propagated: false, expected_value: rawValue }),
    jsonResponse({ propagated: false, expected_value: rawValue }),
  ]);
  const provider = createTestHexDnsProvider(makeConfig(), {
    fetchImpl: fetcher,
    checkRetryDelayMs: 1,
    checkMaxAttempts: 2,
    sleep: async () => {},
  });

  await assert.rejects(
    () => provider.check({
      zone: "example.test",
      challengeFqdn: "_acme-challenge.service.example.test",
      expectedValue: rawValue,
      timeoutSeconds: 120,
      idempotencyKey: "timeout-check-request-id",
    }),
    (error) => {
      assert.ok(error instanceof HexDnsAdapterError);
      assert.equal(error.code, "hexdns_dns01_not_propagated");
      assert.equal(error.retryable, true);
      assert.equal(error.details.attempts, 2);
      assert.doesNotMatch(JSON.stringify(error.toJSON()), /dns01-timeout-value-fragment/);
      return true;
    },
  );

  assert.equal(fetcher.calls.length, 2);
  for (const call of fetcher.calls) {
    assert.equal(JSON.parse(call.options.body).expected_value, rawValue);
  }
});

test("direct Manager API control payloads match adapter payloads", async () => {
  const rawValue = "dns01-control-value-fragment";
  const presentRequest = {
    zone: "example.test",
    fqdn: "service.example.test",
    challengeFqdn: "_acme-challenge.service.example.test",
    value: rawValue,
    ttl: 60,
    idempotencyKey: "control-present-request",
  };
  const checkRequest = {
    zone: "example.test",
    challengeFqdn: "_acme-challenge.service.example.test",
    expectedValue: rawValue,
    timeoutSeconds: 120,
    idempotencyKey: "control-check-request",
  };
  const cleanupRequest = {
    zone: "example.test",
    challengeFqdn: "_acme-challenge.service.example.test",
    value: rawValue,
    idempotencyKey: "control-cleanup-request",
  };
  const fetcher = createMockFetch([
    jsonResponse({ status: "created", value: rawValue }),
    jsonResponse({ propagated: true, expected_value: rawValue }),
    jsonResponse({ removed: 1, value: rawValue }),
  ]);
  const provider = createTestHexDnsProvider(makeConfig(), { fetchImpl: fetcher });

  const present = await provider.present(presentRequest);
  const check = await provider.check(checkRequest);
  const cleanup = await provider.cleanup(cleanupRequest);

  assert.deepEqual(JSON.parse(fetcher.calls[0].options.body), directPresentPayload(presentRequest));
  assert.deepEqual(JSON.parse(fetcher.calls[1].options.body), directCheckPayload(checkRequest));
  assert.deepEqual(JSON.parse(fetcher.calls[2].options.body), directCleanupPayload(cleanupRequest));
  assertNoSensitiveLeak({ present, check, cleanup }, rawValue);
});

test("cleanup and cleanup-stale use Manager API only and preserve safe output", async () => {
  const rawValue = "dns01-cleanup-value-fragment";
  const fetcher = createMockFetch([
    jsonResponse({ data: { removed: 1, value: rawValue } }),
    jsonResponse({ data: { removed_count: 2 } }),
  ]);
  const provider = createTestHexDnsProvider(makeConfig(), { fetchImpl: fetcher });

  const cleanup = await provider.cleanup({
    zone: "example.test",
    challengeFqdn: "_acme-challenge.service.example.test",
    value: rawValue,
    idempotencyKey: "cleanup-request-id",
  });
  const cleanupStale = await provider.cleanupStale({
    zone: "example.test",
    olderThanSeconds: 3600,
    idempotencyKey: "cleanup-stale-request-id",
  });

  assert.equal(fetcher.calls[0].url, `https://hexdns-manager.example.test${HEXDNS_BASE_PATH}/cleanup`);
  assert.equal(fetcher.calls[1].url, `https://hexdns-manager.example.test${HEXDNS_BASE_PATH}/cleanup-stale`);
  assert.equal(fetcher.calls[0].options.headers["Idempotency-Key"], "cleanup-request-id");
  assert.equal(fetcher.calls[1].options.headers["Idempotency-Key"], "cleanup-stale-request-id");
  assert.equal(cleanup.removed, 1);
  assert.equal(cleanupStale.removed, 2);
  assert.doesNotMatch(JSON.stringify({ cleanup, cleanupStale }), /dns01-cleanup-value-fragment/);
});

test("cleanup delivery pending conflict remains safe pending cleanup evidence", async () => {
  const rawValue = "dns01-cleanup-pending-value-fragment";
  const fetcher = createMockFetch([
    jsonResponse({
      errors: [{
        code: "ACME_DNS01_INTENT_NOT_CLEANUP_DELIVERED",
        message: "cleanup proof requires Agent delivery",
      }],
    }, { status: 409 }),
  ]);
  const provider = createTestHexDnsProvider(makeConfig(), { fetchImpl: fetcher });

  const cleanup = await provider.cleanup({
    zone: "example.test",
    challengeFqdn: "_acme-challenge.service.example.test",
    value: rawValue,
    idempotencyKey: "cleanup-pending-request-id",
  });

  assert.equal(cleanup.ok, false);
  assert.equal(cleanup.removed, 0);
  assert.equal(cleanup.providerStatus, "cleanup_delivery_pending");
  assert.equal(cleanup.cleanupPending, true);
  assert.equal(cleanup.cleanupObserved, false);
  assert.doesNotMatch(JSON.stringify(cleanup), /dns01-cleanup-pending-value-fragment|cleanup proof requires Agent delivery/i);
});

test("adapter rejects unauthorized zones and cleanup-stale thresholds below contract minimum", async () => {
  const provider = createTestHexDnsProvider(makeConfig(), {
    fetchImpl: createMockFetch([]),
  });

  await assert.rejects(
    () => provider.present({
      zone: "other.example.test",
      challengeFqdn: "_acme-challenge.service.other.example.test",
      value: "dns01-zone-value-fragment",
    }),
    (error) => {
      assert.equal(error.code, "hexdns_zone_not_allowed");
      assert.doesNotMatch(JSON.stringify(error.toJSON()), /dns01-zone-value-fragment/);
      return true;
    },
  );

  await assert.rejects(
    () => provider.cleanupStale({
      zone: "example.test",
      olderThanSeconds: 299,
    }),
    (error) => {
      assert.equal(error.code, "hexdns_cleanup_stale_threshold_invalid");
      return true;
    },
  );
});

test("HTTP auth failures map to typed safe errors", async () => {
  const rawValue = "dns01-forbidden-value-fragment";
  const fetcher = createMockFetch([
    jsonResponse({ error: "forbidden", value: rawValue }, { status: 403 }),
  ]);
  const provider = createTestHexDnsProvider(makeConfig(), { fetchImpl: fetcher });

  await assert.rejects(
    () => provider.present({
      zone: "example.test",
      challengeFqdn: "_acme-challenge.service.example.test",
      value: rawValue,
    }),
    (error) => {
      assert.equal(error.code, "hexdns_forbidden");
      assert.equal(error.status, 403);
      assert.doesNotMatch(JSON.stringify(error.toJSON()), /dns01-forbidden-value-fragment/);
      return true;
    },
  );
});

test("Agent-delivery-required Manager response maps to explicit external-gate error", async () => {
  const rawValue = "dns01-agent-required-value-fragment";
  const fetcher = createMockFetch([
    jsonResponse({
      code: "ACME_DNS01_AGENT_REQUIRED",
      message: "ACME DNS-01 provider mutation requires the fenced Agent delivery path",
      value: rawValue,
    }, { status: 409 }),
  ]);
  const provider = createTestHexDnsProvider(makeConfig(), { fetchImpl: fetcher });

  await assert.rejects(
    () => provider.present({
      zone: "example.test",
      challengeFqdn: "_acme-challenge.service.example.test",
      value: rawValue,
      idempotencyKey: "agent-required-request-id",
    }),
    (error) => {
      assert.equal(error.code, "hexdns_dns01_agent_delivery_required");
      assert.equal(error.status, 409);
      assert.equal(error.retryable, false);
      assert.equal(error.details.managerCode, "ACME_DNS01_AGENT_REQUIRED");
      assert.equal(error.details.externalGate, "hexdns_agent_dns01_publication");
      assert.equal(error.details.blockedExternal, true);
      assert.doesNotMatch(JSON.stringify(error.toJSON()), /dns01-agent-required-value-fragment/);
      return true;
    },
  );
});

test("HexDNS mTLS config preserves trust bundle and rejects TLS bypass", () => {
  const hexShieldConfig = {
    hex_shield: {
      ...makeHexShieldConfig(),
      profile: "mtls-service",
      mtls: {
        enabled: true,
        client_auth: "required",
        cert_file: "/hexshield/lab/client.crt",
        key_file: "/hexshield/lab/client.key",
        ca_file: "/hexshield/lab/ca.crt",
      },
      dns: makeConfig({
        manager_api_url: "https://hexdns-manager.lab.internal:8443",
      }),
    },
  };
  const valid = validateHexDnsConfig(hexShieldConfig);

  assert.equal(valid.valid, true);
  assert.equal(valid.config.transport.profile, "mtls-service");
  assert.equal(valid.config.transport.mtls.enabled, true);
  assert.equal(valid.config.transport.mtls.certFile, "/hexshield/lab/client.crt");
  assert.equal(valid.config.transport.mtls.keyFile, "/hexshield/lab/client.key");
  assert.equal(valid.config.transport.mtls.caFile, "/hexshield/lab/ca.crt");
  assert.equal(valid.config.transport.rejectUnauthorized, true);
  assert.equal(valid.config.transport.verifyServerName, true);

  assert.doesNotThrow(() => createTestHexDnsProvider(hexShieldConfig, {
    fetchImpl: createMockFetch([
      jsonResponse({
        provider: "hexdns",
        scopes: ["dns01:read", "dns01:present", "dns01:cleanup", "dns01:check"],
        supported_operations: ["capabilities", "present", "check", "cleanup", "cleanup-stale"],
        record_types: ["TXT"],
      }),
    ]),
  }));

  const insecure = validateHexDnsConfig({
    hex_shield: {
      ...makeHexShieldConfig(),
      profile: "mtls-service",
      mtls: {
        enabled: true,
        client_auth: "required",
        cert_file: "/hexshield/lab/client.crt",
        key_file: "/hexshield/lab/client.key",
        ca_file: "/hexshield/lab/ca.crt",
      },
      tls_policy: {
        min_version: "TLS1.3",
        verify_server_name: true,
        rejectUnauthorized: false,
      },
      dns: makeConfig({
        manager_api_url: "https://hexdns-manager.lab.internal:8443",
      }),
    },
  });

  assert.equal(insecure.valid, false);
  assertIssueCode(insecure, "reject_unauthorized_false");
});

test("HexShield config shape can create an HexDNS provider", async () => {
  const fetcher = createMockFetch([
    jsonResponse({
      provider: "hexdns",
      required_scopes: ["dns01:read", "dns01:present", "dns01:cleanup", "dns01:check"],
      operations: ["capabilities", "present", "check", "cleanup", "cleanupStale"],
      recordTypes: ["TXT"],
    }),
  ]);
  const provider = createTestHexDnsProvider({
    hex_shield: makeHexShieldConfig(),
  }, { fetchImpl: fetcher });
  const capabilities = await provider.capabilities();

  assert.equal(capabilities.provider, "hexdns");
  assert.equal(fetcher.calls[0].url, `https://hexdns-manager.example.test${HEXDNS_BASE_PATH}/capabilities`);
});

test("HexDNS Manager API requests fail with a bounded timeout", async () => {
  const server = await startHangingHttpServer();
  try {
    const provider = createTestHexDnsProvider(makeConfig({
      environment: "lab",
      manager_api_url: server.url,
      request_timeout_ms: 100,
      transport_profile: "lab-http-nonlocal",
    }));

    await assert.rejects(
      provider.capabilities(),
      (error) => {
        assert.ok(error instanceof HexDnsAdapterError);
        assert.equal(error.code, "hexdns_request_failed");
        assert.equal(error.operation, "capabilities");
        assert.equal(error.retryable, true);
        assert.match(error.details.error, /timed out/);
        assert.doesNotMatch(JSON.stringify(error.toJSON()), /test-token-fragment|Authorization|Bearer/i);
        return true;
      },
    );
  } finally {
    await server.close();
  }
});

function makeHexShieldConfig(overrides = {}) {
  return {
    version: "v1alpha1",
    app_id: "test-app",
    environment: "prod",
    profile: "tls-server",
    dns: makeConfig(overrides),
    tls_policy: {
      min_version: "TLS1.3",
      verify_server_name: true,
    },
  };
}

function makeConfig(overrides = {}) {
  return {
    provider: "hexdns",
    manager_api_url: "https://hexdns-manager.example.test",
    auth: {
      type: "service_account_token",
      token_file: "/hexshield/secrets/hexdns-dns01-token",
    },
    zones: ["example.test."],
    acme_dns01: {
      ttl_seconds: 60,
      propagation_timeout_seconds: 120,
      cleanup_stale_older_than_seconds: 3600,
    },
    ...overrides,
  };
}

function createTestHexDnsProvider(config, options = {}) {
  return createHexDnsProvider(config, {
    token: "test-token-fragment",
    ...options,
  });
}

function createMockFetch(responses) {
  const calls = [];
  const fetcher = async (url, options) => {
    calls.push({ url, options });
    const response = responses.shift();
    if (!response) {
      throw new Error("unexpected fetch call");
    }
    return response;
  };
  fetcher.calls = calls;
  return fetcher;
}

function jsonResponse(body, options = {}) {
  const status = options.status ?? 200;
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get(name) {
        return name.toLowerCase() === "content-type" ? "application/json" : undefined;
      },
    },
    async json() {
      return body;
    },
  };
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

function directPresentPayload(request) {
  return {
    zone: withDot(request.zone),
    fqdn: withDot(request.fqdn),
    challenge_fqdn: withDot(request.challengeFqdn),
    value: request.value,
    ttl: request.ttl,
    request_id: request.idempotencyKey,
  };
}

function directCheckPayload(request) {
  return {
    zone: withDot(request.zone),
    challenge_fqdn: withDot(request.challengeFqdn),
    expected_value: request.expectedValue,
    timeout_seconds: request.timeoutSeconds,
    request_id: request.idempotencyKey,
  };
}

function directCleanupPayload(request) {
  return {
    zone: withDot(request.zone),
    challenge_fqdn: withDot(request.challengeFqdn),
    value: request.value,
    request_id: request.idempotencyKey,
  };
}

function withDot(value) {
  return value.endsWith(".") ? value : `${value}.`;
}

function assertNoSensitiveLeak(value, sensitive) {
  assert.doesNotMatch(JSON.stringify(value), new RegExp(sensitive));
}

function assertIssueCode(result, code) {
  assert.ok(
    result.issues.some((issue) => issue.code === code),
    `expected issue code ${code}; got ${JSON.stringify(result.issues)}`,
  );
}
