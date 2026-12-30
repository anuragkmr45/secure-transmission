import test from "node:test";
import assert from "node:assert/strict";
import { chmod, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  HEXDNS_APPLICATION_RECORDS_BASE_PATH,
  HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
  HexDnsApplicationRecordsError,
  createHexDnsApplicationRecordsClient,
} from "../internal/integrations/hexdns/application-records.js";

const TOKEN = "application-record-scoped-token-fragment";

test("HexDNS application-record client is disabled by default", async () => {
  const client = createHexDnsApplicationRecordsClient();

  assert.equal(client.enabled, false);
  assert.equal(client.classification, "BLOCKED_EXTERNAL");
  await assert.rejects(
    () => client.RequestApplicationRecord(applicationRecordRequest()),
    (error) => {
      assert.ok(error instanceof HexDnsApplicationRecordsError);
      assert.equal(error.code, "hexdns_application_records_disabled");
      assert.equal(error.classification, "BLOCKED_EXTERNAL");
      assert.equal(error.details.generic_record_crud_substitute_allowed, false);
      return true;
    },
  );
});

test("HexDNS application-record disabled client ignores live endpoint configuration", async () => {
  const client = createHexDnsApplicationRecordsClient({
    enabled: false,
    managerApiUrl: "http://not-allowed.example.test",
    tokenFile: "/tmp/hexshield-missing-hexdns-token",
  });

  assert.equal(client.enabled, false);
  assert.equal(client.classification, "BLOCKED_EXTERNAL");
  await assert.rejects(
    () => client.GetCapabilities(),
    (error) => {
      assert.equal(error.code, "hexdns_application_records_disabled");
      return true;
    },
  );
});

test("HexDNS application-record capabilities verify the dedicated contract", async () => {
  const fetcher = createMockFetch([
    jsonResponse({ data: capabilitiesResponse() }),
  ]);
  const { client, cleanup } = await createEnabledTokenFileClient({ fetchImpl: fetcher });
  try {
    const capabilities = await client.GetCapabilities();

    assert.equal(capabilities.ok, true);
    assert.equal(capabilities.product, "HexDNS");
    assert.equal(capabilities.contractVersion, HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION);
    assert.equal(capabilities.applicationRecord.completeRRSetRequired, true);
    assert.equal(capabilities.applicationRecord.approvedGatewayVIPRequired, true);
    assert.equal(capabilities.applicationRecord.broadZoneAdministration, false);
    assert.equal(capabilities.containsLiveHexDnsEvidence, false);
    assert.equal(fetcher.calls[0].url, `${HEXDNS_APPLICATION_RECORDS_BASE_PATH}/capabilities`);
    assert.equal(fetcher.calls[0].options.headers.authorization, `Bearer ${TOKEN}`);
  } finally {
    await cleanup();
  }
});

test("HexDNS application-record client accepts explicit HexShield env configuration", async () => {
  const fetcher = createMockFetch([
    jsonResponse({ data: capabilitiesResponse() }),
  ]);
  const { tokenFile, cleanup } = await createTokenFile();
  const keys = [
    "HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL",
    "HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE",
    "HEXDNS_APPLICATION_RECORD_SCOPED_TOKEN_FILE",
    "HEXSHIELD_HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP",
    "HEXDNS_MANAGER_API_URL",
    "HEXDNS_SCOPED_TOKEN_FILE",
  ];
  const prior = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  try {
    delete process.env.HEXDNS_MANAGER_API_URL;
    delete process.env.HEXDNS_SCOPED_TOKEN_FILE;
    delete process.env.HEXDNS_APPLICATION_RECORD_SCOPED_TOKEN_FILE;
    process.env.HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL = "http://hexdns-manager.example.test";
    process.env.HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE = tokenFile;
    process.env.HEXSHIELD_HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP = "true";

    const client = createHexDnsApplicationRecordsClient({
      enabled: true,
      fetchImpl: fetcher,
    });
    const capabilities = await client.GetCapabilities();

    assert.equal(client.enabled, true);
    assert.equal(capabilities.ok, true);
    assert.equal(fetcher.calls[0].options.headers.authorization, `Bearer ${TOKEN}`);
  } finally {
    for (const [key, value] of Object.entries(prior)) {
      if (value === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = value;
      }
    }
    await cleanup();
  }
});

test("HexDNS application-record client accepts the dedicated live-lab scoped token alias", async () => {
  const fetcher = createMockFetch([
    jsonResponse({ data: capabilitiesResponse() }),
  ]);
  const { tokenFile, cleanup } = await createTokenFile();
  const keys = [
    "HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL",
    "HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE",
    "HEXDNS_APPLICATION_RECORD_SCOPED_TOKEN_FILE",
    "HEXSHIELD_HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP",
    "HEXDNS_MANAGER_API_URL",
    "HEXDNS_SCOPED_TOKEN_FILE",
  ];
  const prior = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  try {
    process.env.HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL = "";
    process.env.HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE = "";
    process.env.HEXDNS_MANAGER_API_URL = "http://hexdns-manager.example.test";
    process.env.HEXDNS_APPLICATION_RECORD_SCOPED_TOKEN_FILE = tokenFile;
    delete process.env.HEXDNS_SCOPED_TOKEN_FILE;
    process.env.HEXSHIELD_HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP = "true";

    const client = createHexDnsApplicationRecordsClient({
      enabled: true,
      fetchImpl: fetcher,
    });
    const capabilities = await client.GetCapabilities();

    assert.equal(client.enabled, true);
    assert.equal(capabilities.ok, true);
    assert.equal(fetcher.calls[0].options.headers.authorization, `Bearer ${TOKEN}`);
  } finally {
    for (const [key, value] of Object.entries(prior)) {
      if (value === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = value;
      }
    }
    await cleanup();
  }
});

test("HexDNS application-record client ignores empty HexShield env overrides", async () => {
  const fetcher = createMockFetch([
    jsonResponse({ data: capabilitiesResponse() }),
  ]);
  const { tokenFile, cleanup } = await createTokenFile();
  const keys = [
    "HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL",
    "HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE",
    "HEXDNS_APPLICATION_RECORD_SCOPED_TOKEN_FILE",
    "HEXSHIELD_HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP",
    "HEXDNS_MANAGER_API_URL",
    "HEXDNS_SCOPED_TOKEN_FILE",
    "HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP",
  ];
  const prior = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  try {
    process.env.HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL = "";
    process.env.HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE = "";
    process.env.HEXDNS_APPLICATION_RECORD_SCOPED_TOKEN_FILE = "";
    process.env.HEXDNS_MANAGER_API_URL = "http://hexdns-manager.example.test";
    process.env.HEXDNS_SCOPED_TOKEN_FILE = tokenFile;
    process.env.HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP = "true";

    const client = createHexDnsApplicationRecordsClient({
      enabled: true,
      fetchImpl: fetcher,
    });
    const capabilities = await client.GetCapabilities();

    assert.equal(client.enabled, true);
    assert.equal(capabilities.ok, true);
    assert.equal(fetcher.calls[0].options.headers.authorization, `Bearer ${TOKEN}`);
  } finally {
    for (const [key, value] of Object.entries(prior)) {
      if (value === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = value;
      }
    }
    await cleanup();
  }
});

test("HexDNS application-record live clients reject inline scoped tokens", () => {
  assert.throws(
    () => createHexDnsApplicationRecordsClient({
      enabled: true,
      managerApiUrl: "https://hexdns-manager.example.test",
      token: TOKEN,
      fetchImpl: createMockFetch([]),
    }),
    (error) => {
      assert.equal(error.code, "hexdns_application_records_inline_token_forbidden");
      assert.equal(error.details.rawTokenAccepted, false);
      assert.equal(error.details.tokenFileRequired, true);
      assert.doesNotMatch(JSON.stringify(error.toJSON()), new RegExp(TOKEN));
      return true;
    },
  );

  assert.throws(
    () => createHexDnsApplicationRecordsClient({
      enabled: true,
      managerApiUrl: "https://hexdns-manager.example.test",
      fetchImpl: createMockFetch([]),
    }),
    (error) => {
      assert.equal(error.code, "hexdns_application_records_token_file_required");
      return true;
    },
  );
});

test("HexDNS application-record live clients reject unsafe Manager API URL components", async () => {
  const { tokenFile, cleanup } = await createTokenFile();
  try {
    assert.throws(
      () => createHexDnsApplicationRecordsClient({
        enabled: true,
        managerApiUrl: "https://user:pass@hexdns-manager.example.test",
        tokenFile,
        fetchImpl: createMockFetch([]),
      }),
      (error) => {
        assert.equal(error.code, "hexdns_application_records_manager_url_credentials_forbidden");
        assert.doesNotMatch(JSON.stringify(error.toJSON()), /user:pass/);
        return true;
      },
    );

    assert.throws(
      () => createHexDnsApplicationRecordsClient({
        enabled: true,
        managerApiUrl: "https://hexdns-manager.example.test?token=opaque#records",
        tokenFile,
        fetchImpl: createMockFetch([]),
      }),
      (error) => {
        assert.equal(error.code, "hexdns_application_records_manager_url_query_fragment_forbidden");
        assert.doesNotMatch(JSON.stringify(error.toJSON()), /token=opaque/);
        return true;
      },
    );
  } finally {
    await cleanup();
  }
});

test("HexDNS application-record client bounds unresponsive Manager API requests", async () => {
  const server = await startHangingHttpServer();
  const { tokenFile, cleanup } = await createTokenFile();
  try {
    const client = createHexDnsApplicationRecordsClient({
      enabled: true,
      managerApiUrl: server.url,
      tokenFile,
      allowHttp: true,
      requestTimeoutMs: 100,
    });

    await assert.rejects(
      client.GetCapabilities(),
      (error) => {
        assert.ok(error instanceof HexDnsApplicationRecordsError);
        assert.equal(error.code, "hexdns_application_records_request_failed");
        assert.equal(error.operation, "GetCapabilities");
        assert.equal(error.retryable, true);
        assert.match(error.details.error, /timed out/);
        assert.doesNotMatch(JSON.stringify(error.toJSON()), new RegExp(TOKEN));
        assert.doesNotMatch(JSON.stringify(error.toJSON()), /Authorization|Bearer/i);
        return true;
      },
    );
  } finally {
    await server.close();
    await cleanup();
  }
});

test("HexDNS application-record client rejects invalid Manager API request timeouts", async () => {
  const { tokenFile, cleanup } = await createTokenFile();
  try {
    assert.throws(
      () => createHexDnsApplicationRecordsClient({
        enabled: true,
        managerApiUrl: "https://hexdns-manager.example.test",
        tokenFile,
        requestTimeoutMs: 99,
      }),
      (error) => {
        assert.ok(error instanceof HexDnsApplicationRecordsError);
        assert.equal(error.code, "hexdns_application_records_request_timeout_invalid");
        assert.equal(error.operation, "configure");
        return true;
      },
    );
  } finally {
    await cleanup();
  }
});

test("HexDNS application-record token files require protected custody before read", async () => {
  const directory = await mkdtemp(join(tmpdir(), "hexshield-hexdns-token-"));
  try {
    const tokenFile = join(directory, "token");
    const tokenLink = join(directory, "token-link");
    await writeFile(tokenFile, TOKEN, { mode: 0o600 });
    await chmod(tokenFile, 0o644);

    assert.throws(
      () => createHexDnsApplicationRecordsClient({
        enabled: true,
        managerApiUrl: "https://hexdns-manager.example.test",
        tokenFile,
        fetchImpl: createMockFetch([]),
      }),
      (error) => {
        assert.equal(error.code, "hexdns_application_records_material_file_permissions_too_broad");
        assert.equal(error.details.kind, "scoped_token");
        assert.equal(error.details.protectedMaterial, true);
        assert.doesNotMatch(JSON.stringify(error.toJSON()), new RegExp(TOKEN));
        assert.doesNotMatch(JSON.stringify(error.toJSON()), new RegExp(escapeRegExp(tokenFile)));
        return true;
      },
    );

    await chmod(tokenFile, 0o600);
    await symlink(tokenFile, tokenLink);
    assert.throws(
      () => createHexDnsApplicationRecordsClient({
        enabled: true,
        managerApiUrl: "https://hexdns-manager.example.test",
        tokenFile: tokenLink,
        fetchImpl: createMockFetch([]),
      }),
      (error) => {
        assert.equal(error.code, "hexdns_application_records_material_file_symlink_forbidden");
        assert.doesNotMatch(JSON.stringify(error.toJSON()), new RegExp(escapeRegExp(tokenFile)));
        assert.doesNotMatch(JSON.stringify(error.toJSON()), new RegExp(escapeRegExp(tokenLink)));
        return true;
      },
    );

    const fetcher = createMockFetch([
      jsonResponse({ data: capabilitiesResponse() }),
    ]);
    const client = createHexDnsApplicationRecordsClient({
      enabled: true,
      managerApiUrl: "https://hexdns-manager.example.test",
      tokenFile,
      fetchImpl: fetcher,
    });

    await client.GetCapabilities();

    assert.equal(fetcher.calls[0].options.headers.authorization, `Bearer ${TOKEN}`);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("HexDNS application-record client supports optional Manager API mTLS material", async () => {
  const directory = await mkdtemp(join(tmpdir(), "hexshield-hexdns-mtls-"));
  const clientKey = "-----BEGIN PRIVATE KEY-----\nmtls-secret-key-fragment\n-----END PRIVATE KEY-----";
  const clientCert = "-----BEGIN CERTIFICATE-----\nmtls-client-cert-fragment\n-----END CERTIFICATE-----";
  const ca = "-----BEGIN CERTIFICATE-----\nmtls-ca-fragment\n-----END CERTIFICATE-----";
  try {
    const tokenFile = join(directory, "token");
    const caFile = join(directory, "manager-ca.pem");
    const clientCertFile = join(directory, "client.crt");
    const clientKeyFile = join(directory, "client.key");
    await writeFile(tokenFile, TOKEN, { mode: 0o600 });
    await writeFile(caFile, ca, { mode: 0o644 });
    await writeFile(clientCertFile, clientCert, { mode: 0o644 });
    await writeFile(clientKeyFile, clientKey, { mode: 0o600 });
    await chmod(tokenFile, 0o600);
    await chmod(caFile, 0o644);
    await chmod(clientCertFile, 0o644);
    await chmod(clientKeyFile, 0o600);

    assert.throws(
      () => createHexDnsApplicationRecordsClient({
        enabled: true,
        managerApiUrl: "https://hexdns-manager.example.test",
        tokenFile,
        clientCertFile,
        fetchImpl: createMockFetch([]),
      }),
      (error) => {
        assert.equal(error.code, "hexdns_application_records_mtls_config_incomplete");
        assert.equal(error.details.clientCertificateConfigured, true);
        assert.equal(error.details.clientKeyConfigured, false);
        return true;
      },
    );

    const fetcher = createMockFetch([
      jsonResponse({ data: capabilitiesResponse() }),
    ]);
    const client = createHexDnsApplicationRecordsClient({
      enabled: true,
      managerApiUrl: "https://hexdns-manager.example.test",
      tokenFile,
      caFile,
      clientCertFile,
      clientKeyFile,
      fetchImpl: fetcher,
    });

    await client.GetCapabilities();

    assert.equal(fetcher.calls[0].options.headers.authorization, `Bearer ${TOKEN}`);

    const failingFetcher = createMockFetch([
      jsonResponse({
        reason: clientKey,
        token: TOKEN,
        certificate: clientCert,
      }, { status: 403 }),
    ]);
    const failingClient = createHexDnsApplicationRecordsClient({
      enabled: true,
      managerApiUrl: "https://hexdns-manager.example.test",
      tokenFile,
      caFile,
      clientCertFile,
      clientKeyFile,
      fetchImpl: failingFetcher,
    });

    await assert.rejects(
      () => failingClient.GetCapabilities(),
      (error) => {
        const serialized = JSON.stringify(error.toJSON());
        assert.doesNotMatch(serialized, /mtls-secret-key-fragment/);
        assert.doesNotMatch(serialized, /mtls-client-cert-fragment/);
        assert.doesNotMatch(serialized, new RegExp(TOKEN));
        return true;
      },
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("HexDNS application-record request uses the dedicated Manager API and idempotency", async () => {
  const fetcher = createMockFetch([
    jsonResponse({ data: applicationRecordResponse() }, { status: 202 }),
  ]);
  const { client, cleanup } = await createEnabledTokenFileClient({ fetchImpl: fetcher });
  try {
    const result = await client.RequestApplicationRecord({
      ...applicationRecordRequest(),
      idempotencyKey: "app-record-idempotency-0001",
    });

    assert.equal(result.ok, true);
    assert.equal(result.changeId, "change-0001");
    assert.equal(result.deliveryStatus, "desired_state_recorded");
    assert.equal(result.agentStatus, "pending_agent_delivery");
    assert.equal(result.appliedStatus, "not_applied");
    assert.equal(result.authoritativeVerification, "not_observed");
    assert.equal(result.containsLiveHexDnsEvidence, false);
    assert.equal(result.requestAcceptedIsLiveProof, false);
    assert.equal(result.genericRecordCrudSubstituteAllowed, false);

    const call = fetcher.calls[0];
    assert.equal(call.url, `${HEXDNS_APPLICATION_RECORDS_BASE_PATH}/application-records`);
    assert.equal(call.options.method, "POST");
    assert.equal(call.options.headers["Idempotency-Key"], "app-record-idempotency-0001");
    assert.equal(call.options.headers.authorization, `Bearer ${TOKEN}`);
    assert.deepEqual(JSON.parse(call.options.body), applicationRecordRequest());
  } finally {
    await cleanup();
  }
});

test("HexDNS application-record release uses the dedicated scoped cleanup operation", async () => {
  const fetcher = createMockFetch([
    jsonResponse({
      data: {
        ...applicationRecordResponse(),
        deliveryStatus: "release_recorded",
        agentStatus: "release_pending",
        appliedStatus: "release_pending",
        authoritativeVerification: "pending",
      },
    }, { status: 202 }),
  ]);
  const { client, cleanup } = await createEnabledTokenFileClient({ fetchImpl: fetcher });
  try {
    const release = {
      serviceIdentity: "hexshield-control-plane",
      applicationId: "app-1",
      applicationGeneration: "7",
      zone: "example.test",
      fqdn: "app.example.test.",
      recordType: "A",
      values: ["192.0.2.10"],
      gatewayClusterId: "gateway-a",
      changeId: "change-0001",
      correlationId: "release-correlation-0001",
      releaseReason: "application_deleted",
    };
    const result = await client.ReleaseApplicationRecord({
      ...release,
      idempotencyKey: "app-record-release-idempotency-0001",
    });

    assert.equal(result.ok, true);
    assert.equal(result.changeId, "change-0001");
    assert.equal(result.deliveryStatus, "release_recorded");
    assert.equal(result.containsLiveHexDnsEvidence, false);

    const call = fetcher.calls[0];
    assert.equal(call.url, `${HEXDNS_APPLICATION_RECORDS_BASE_PATH}/application-records/change-0001/release`);
    assert.equal(call.options.method, "POST");
    assert.equal(call.options.headers["Idempotency-Key"], "app-record-release-idempotency-0001");
    assert.equal(call.options.headers.authorization, `Bearer ${TOKEN}`);
    assert.deepEqual(JSON.parse(call.options.body), release);
  } finally {
    await cleanup();
  }
});

test("HexDNS application-record read methods preserve binding filters", async () => {
  const fetcher = createMockFetch([
    jsonResponse({ data: applicationRecordResponse() }),
    jsonResponse({ data: { changeId: "change-0001", contractVersion: HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION, applicationRecord: applicationRecordResponse().desiredRecordSet } }),
    jsonResponse({ data: { ...applicationRecordResponse(), authoritativeVerification: "observed", appliedStatus: "independently_observed" } }),
  ]);
  const { client, cleanup } = await createEnabledTokenFileClient({ fetchImpl: fetcher });
  try {
    const change = await client.GetApplicationRecordChange("change-0001", { fqdn: "app.example.test.", recordType: "A" });
    const desired = await client.GetApplicationRecordDesiredState("change-0001", { fqdn: "app.example.test.", recordType: "A" });
    const authoritative = await client.GetAuthoritativeVerification("change-0001", { fqdn: "app.example.test.", recordType: "A" });

    assert.equal(change.changeId, "change-0001");
    assert.equal(desired.applicationRecord.name, "app");
    assert.equal(authoritative.containsLiveHexDnsEvidence, true);
    assert.equal(fetcher.calls[0].url, `${HEXDNS_APPLICATION_RECORDS_BASE_PATH}/application-records/change-0001?fqdn=app.example.test.&recordType=A`);
    assert.equal(fetcher.calls[1].url, `${HEXDNS_APPLICATION_RECORDS_BASE_PATH}/application-records/change-0001/desired-state?fqdn=app.example.test.&recordType=A`);
    assert.equal(fetcher.calls[2].url, `${HEXDNS_APPLICATION_RECORDS_BASE_PATH}/application-records/change-0001/authoritative-verification?fqdn=app.example.test.&recordType=A`);
  } finally {
    await cleanup();
  }
});

test("HexDNS application-record client rejects unapproved gateway values before Manager API mutation", async () => {
  const fetcher = createMockFetch([]);
  const { client, cleanup } = await createEnabledTokenFileClient({ fetchImpl: fetcher });
  try {
    await assert.rejects(
      () => client.RequestApplicationRecord({
        ...applicationRecordRequest(),
        values: ["10.20.4.99"],
        approvedGatewayVIPs: ["10.20.4.11"],
      }),
      (error) => {
        assert.equal(error.code, "hexdns_application_record_gateway_values_unapproved");
        return true;
      },
    );
    assert.equal(fetcher.calls.length, 0);
  } finally {
    await cleanup();
  }
});

test("HexDNS application-record client rejects duplicate RRset values before Manager API mutation", async () => {
  const fetcher = createMockFetch([]);
  const { client, cleanup } = await createEnabledTokenFileClient({ fetchImpl: fetcher });
  try {
    await assert.rejects(
      () => client.RequestApplicationRecord({
        ...applicationRecordRequest(),
        values: ["10.20.4.11", "10.20.4.11"],
        approvedGatewayVIPs: ["10.20.4.11", "10.20.4.11"],
      }),
      (error) => {
        assert.equal(error.code, "hexdns_application_record_duplicate_values");
        return true;
      },
    );
    assert.equal(fetcher.calls.length, 0);
  } finally {
    await cleanup();
  }
});

test("HexDNS application-record errors are typed and redacted", async () => {
  const fetcher = createMockFetch([
    jsonResponse({
      code: "HEXSHIELD_APP_RECORD_SCOPE_FORBIDDEN",
      token: TOKEN,
      secret: "must-not-leak",
    }, { status: 403 }),
  ]);
  const { client, cleanup } = await createEnabledTokenFileClient({ fetchImpl: fetcher });
  try {
    await assert.rejects(
      () => client.RequestApplicationRecord({
        ...applicationRecordRequest(),
        idempotencyKey: "forbidden-app-record",
      }),
      (error) => {
        assert.equal(error.code, "hexdns_application_records_forbidden");
        assert.equal(error.status, 403);
        assert.equal(error.retryable, false);
        assert.doesNotMatch(JSON.stringify(error.toJSON()), new RegExp(TOKEN));
        return true;
      },
    );
  } finally {
    await cleanup();
  }
});

test("HexDNS application-record errors parse Manager envelope arrays", async () => {
  const fetcher = createMockFetch([
    jsonResponse({
      data: null,
      errors: [{
        code: "HEXSHIELD_APP_RECORD_CHANGE_SETS_DISABLED",
        message: "HexShield application records require the zone change-set concurrency path",
        token: TOKEN,
      }],
    }, { status: 409 }),
  ]);
  const { client, cleanup } = await createEnabledTokenFileClient({ fetchImpl: fetcher });
  try {
    await assert.rejects(
      () => client.RequestApplicationRecord({
        ...applicationRecordRequest(),
        idempotencyKey: "change-sets-disabled-app-record",
      }),
      (error) => {
        assert.equal(error.code, "hexdns_application_record_change_sets_disabled");
        assert.equal(error.message, "HexShield application records require the zone change-set concurrency path");
        assert.equal(error.details.managerCode, "HEXSHIELD_APP_RECORD_CHANGE_SETS_DISABLED");
        assert.equal(error.status, 409);
        assert.equal(error.retryable, false);
        assert.doesNotMatch(JSON.stringify(error.toJSON()), new RegExp(TOKEN));
        return true;
      },
    );
  } finally {
    await cleanup();
  }
});

test("HexDNS application-record request reports missing zone SOA distinctly", async () => {
  const fetcher = createMockFetch([
    jsonResponse({
      data: null,
      errors: [{
        code: "HEXSHIELD_APP_RECORD_SOA_UNAVAILABLE",
        message: "HexShield application-record publication requires an advanceable SOA desired record set",
      }],
    }, { status: 409 }),
  ]);
  const { client, cleanup } = await createEnabledTokenFileClient({ fetchImpl: fetcher });
  try {
    await assert.rejects(
      () => client.RequestApplicationRecord({
        ...applicationRecordRequest(),
        idempotencyKey: "soa-unavailable-app-record",
      }),
      (error) => {
        assert.equal(error.code, "hexdns_application_record_soa_unavailable");
        assert.equal(error.message, "HexShield application-record publication requires an advanceable SOA desired record set");
        assert.equal(error.details.managerCode, "HEXSHIELD_APP_RECORD_SOA_UNAVAILABLE");
        assert.equal(error.status, 409);
        assert.equal(error.retryable, false);
        assert.doesNotMatch(JSON.stringify(error.toJSON()), new RegExp(TOKEN));
        return true;
      },
    );
  } finally {
    await cleanup();
  }
});

test("HexDNS application-record request reports missing HexDNS zone distinctly", async () => {
  const fetcher = createMockFetch([
    jsonResponse({
      data: null,
      errors: [{
        code: "NOT_FOUND",
        message: "requested object was not found",
      }],
    }, { status: 404 }),
  ]);
  const { client, cleanup } = await createEnabledTokenFileClient({ fetchImpl: fetcher });
  try {
    await assert.rejects(
      () => client.RequestApplicationRecord({
        ...applicationRecordRequest(),
        idempotencyKey: "missing-zone-app-record",
      }),
      (error) => {
        assert.equal(error.code, "hexdns_application_record_zone_not_found");
        assert.equal(error.message, "requested object was not found");
        assert.equal(error.details.managerCode, "NOT_FOUND");
        assert.equal(error.status, 404);
        assert.equal(error.retryable, false);
        return true;
      },
    );
  } finally {
    await cleanup();
  }
});

async function createEnabledTokenFileClient(options = {}) {
  const { directory, tokenFile, cleanup } = await createTokenFile();
  return {
    client: createHexDnsApplicationRecordsClient({
      enabled: true,
      managerApiUrl: "https://hexdns-manager.example.test",
      tokenFile,
      ...options,
    }),
    tokenFile,
    cleanup,
  };
}

async function createTokenFile() {
  const directory = await mkdtemp(join(tmpdir(), "hexshield-hexdns-app-record-token-"));
  const tokenFile = join(directory, "token");
  await writeFile(tokenFile, `${TOKEN}\n`, { mode: 0o600 });
  await chmod(tokenFile, 0o600);
  return {
    directory,
    tokenFile,
    cleanup: () => rm(directory, { recursive: true, force: true }),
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

function createMockFetch(responses) {
  const calls = [];
  const fetcher = async (url, options) => {
    calls.push({ url, options });
    const response = responses.shift();
    if (!response) {
      throw new Error("unexpected HexDNS application-record fetch");
    }
    return response;
  };
  fetcher.calls = calls;
  return fetcher;
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function jsonResponse(body, { status = 200 } = {}) {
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

function capabilitiesResponse() {
  return {
    contractVersion: HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
    product: "HexDNS",
    operations: [
      "GetCapabilities",
      "RequestApplicationRecord",
      "ReleaseApplicationRecord",
      "GetApplicationRecordChange",
      "GetApplicationRecordDesiredState",
      "GetApplicationRecordObservedState",
      "GetAuthoritativeVerification",
      "RequestDNS01Present",
      "GetDNS01Status",
      "RequestDNS01Cleanup",
      "RequestDNS01CleanupStale",
      "CheckDNS01Propagation",
    ],
    applicationRecord: {
      allowedRecordTypes: ["A", "AAAA", "CNAME"],
      cnameRequiresApproval: true,
      completeRRSetRequired: true,
      approvedGatewayVIPRequired: true,
      broadZoneAdministration: false,
      forbiddenRecordTypes: ["NS", "SOA", "DNSKEY", "DS", "TXT", "MX", "SRV", "PTR", "CAA"],
      ttl: { min: 30, max: 3600 },
    },
    dns01: {
      integration: "acme-dns01",
      permissions: ["dns01:read", "dns01:present", "dns01:cleanup", "dns01:check"],
      routes: {},
      truthModel: {},
      zoneScopePattern: "dns01:zone:<zone-name>",
    },
    authorization: {
      permissions: ["hexshield:read", "hexshield:application_records:write"],
      scopePrefixes: ["hexshield:zone:"],
    },
    truthModel: {
      requestAccepted: "desired_state_recorded",
      requestAcceptedDoesNotMean: ["agent_applied", "authoritative_dns_live", "converged"],
      authoritativeSuccessRequires: ["agent_delivery", "PowerDNS_readback", "secondary_convergence", "dnsdist_vip_answer", "independent_observer_evidence", "no_prohibited_drift"],
    },
  };
}

function applicationRecordRequest() {
  return {
    serviceIdentity: "hexshield-dev",
    applicationId: "checkout",
    applicationGeneration: "1",
    applicationOwner: "payments-team",
    environment: "dev",
    site: "dc1",
    namespace: "payments",
    zone: "example.test.",
    fqdn: "app.example.test.",
    recordType: "A",
    values: ["10.20.4.11"],
    gatewayClusterId: "gateway-a",
    approvedGatewayVIPs: ["10.20.4.11"],
    ttl: 300,
    correlationId: "qa-correlation-0001",
    requestExpiresAt: "2030-01-01T00:00:00Z",
    approvalContext: {
      approvalId: "approval-0001",
      approvedBy: "qa",
      reason: "local integration QA",
    },
  };
}

function applicationRecordResponse() {
  return {
    requestId: "app-record-idempotency-0001",
    changeId: "change-0001",
    contractVersion: HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
    serviceIdentity: "hexshield-dev",
    applicationId: "checkout",
    applicationGeneration: "1",
    applicationOwner: "payments-team",
    environment: "dev",
    site: "dc1",
    namespace: "payments",
    zoneId: "zone-0001",
    zone: "example.test.",
    fqdn: "app.example.test.",
    recordName: "app",
    recordType: "A",
    ttl: 300,
    values: ["10.20.4.11"],
    gatewayClusterId: "gateway-a",
    approvalState: "preapproved_by_policy",
    desiredGeneration: 7,
    desiredDigest: "digest",
    deliveryStatus: "desired_state_recorded",
    agentStatus: "pending_agent_delivery",
    appliedStatus: "not_applied",
    authoritativeVerification: "not_observed",
    convergenceState: "not_observed",
    driftResult: "unknown",
    retryable: true,
    auditEvidenceReference: "zone_change_set:change-0001",
    createdAt: "2030-01-01T00:00:00Z",
    updatedAt: "2030-01-01T00:00:00Z",
    links: {
      change: "/api/v1/integrations/hexshield/application-records/change-0001",
    },
    desiredRecordSet: {
      name: "app",
      type: "A",
      ttl: 300,
      values: ["10.20.4.11"],
    },
  };
}
