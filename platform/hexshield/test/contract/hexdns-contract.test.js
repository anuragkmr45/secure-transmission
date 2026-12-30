import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

import {
  HexDnsAdapterError,
  HEXDNS_BASE_PATH,
  createHexDnsProvider,
} from "../../internal/dns/hexdns/client.js";
import {
  HEXDNS_CONTRACT_BASE_PATH,
  HEXDNS_CONTRACT_AGENT_REQUIRED_CAPABILITIES_RESPONSE,
  HEXDNS_CONTRACT_CAPABILITIES_RESPONSE,
  HEXDNS_CONTRACT_CONFIG,
  HEXDNS_CONTRACT_ERROR_CASES,
  HEXDNS_CONTRACT_REQUESTS,
  HEXDNS_CONTRACT_ROUTES,
  HEXDNS_CONTRACT_REQUIRED_SCOPES,
  HEXDNS_PINNED_COMMIT,
  HEXDNS_PINNED_CONTRACT_SCENARIOS,
  HEXDNS_PINNED_VERSION,
  HEXDNS_TEST_FIXTURE_DNS01_VALUE,
  HEXDNS_TEST_FIXTURE_TOKEN,
} from "./hexdns-contract-fixtures.js";

const pinnedFixturePath = new URL(
  `../fixtures/hexdns/${HEXDNS_PINNED_COMMIT}/dns01-contract-fixtures.json`,
  import.meta.url,
);
const contractSummaryPath = new URL(
  `../../evidence/contracts/hexdns/${HEXDNS_PINNED_COMMIT}/contract-summary.json`,
  import.meta.url,
);
const contractDiffPath = new URL(
  `../../evidence/contracts/hexdns/${HEXDNS_PINNED_COMMIT}/contract-diff.json`,
  import.meta.url,
);
const snapshotDocPath = new URL("../../docs/integrations/hexdns/HEXDNS_CONTRACT_SNAPSHOT.md", import.meta.url);

test("HexDNS contract fixtures match the adapter base path", () => {
  assert.equal(HEXDNS_BASE_PATH, HEXDNS_CONTRACT_BASE_PATH);
  assert.deepEqual(
    HEXDNS_CONTRACT_ROUTES.map((route) => route.path),
    ["/capabilities", "/present", "/check", "/cleanup", "/cleanup-stale"],
  );
});

test("capabilities contract accepts dns01-only scopes and normalized operations", async () => {
  const fetcher = createMockFetch([
    jsonResponse(HEXDNS_CONTRACT_CAPABILITIES_RESPONSE),
  ]);
  const provider = createContractHexDnsProvider(HEXDNS_CONTRACT_CONFIG, { fetchImpl: fetcher });
  const capabilities = await provider.capabilities();

  assert.equal(capabilities.provider, "hexdns");
  assert.deepEqual(capabilities.recordTypes, ["TXT"]);
  assert.equal(capabilities.ttlRange.min, 30);
  assert.equal(capabilities.ttlRange.max, 300);
  assert.equal(capabilities.supportsCleanupStale, true);
  assert.ok(capabilities.operations.includes("cleanupStale"));
  for (const scope of HEXDNS_CONTRACT_REQUIRED_SCOPES) {
    assert.ok(capabilities.scopes.includes(scope), `missing scope ${scope}`);
  }

  assertCall(fetcher.calls[0], "GET", "/capabilities");
});

test("capabilities contract accepts fenced Agent delivery required status without broad scopes", async () => {
  const fetcher = createMockFetch([
    jsonResponse(HEXDNS_CONTRACT_AGENT_REQUIRED_CAPABILITIES_RESPONSE),
  ]);
  const provider = createContractHexDnsProvider(HEXDNS_CONTRACT_CONFIG, { fetchImpl: fetcher });
  const capabilities = await provider.capabilities();

  assert.equal(capabilities.provider, "hexdns");
  assert.deepEqual(capabilities.recordTypes, ["TXT"]);
  assert.ok(capabilities.operations.includes("present"));
  assert.ok(capabilities.operations.includes("cleanupStale"));
  assert.ok(capabilities.scopes.includes("dns01:present"));
  assert.ok(capabilities.scopes.includes("dns01:zone:example.test"));
  assertCall(fetcher.calls[0], "GET", "/capabilities");
});

test("pinned HexDNS snapshot artifacts distinguish fixtures from live evidence", async () => {
  const fixture = JSON.parse(await readFile(pinnedFixturePath, "utf8"));
  const summary = JSON.parse(await readFile(contractSummaryPath, "utf8"));
  const diff = JSON.parse(await readFile(contractDiffPath, "utf8"));
  const snapshot = await readFile(snapshotDocPath, "utf8");

  assert.equal(fixture.classification, "TEST_FIXTURE_ONLY");
  assert.equal(fixture.pinned_hexdns.commit, HEXDNS_PINNED_COMMIT);
  assert.equal(fixture.pinned_hexdns.version, HEXDNS_PINNED_VERSION);
  assert.equal(fixture.contains_live_hexdns_evidence, false);
  assert.deepEqual(fixture.scenario_names, HEXDNS_PINNED_CONTRACT_SCENARIOS);
  assert.equal(new Set(fixture.scenario_names).size, HEXDNS_PINNED_CONTRACT_SCENARIOS.length);

  assert.equal(summary.hexdns_source.commit, HEXDNS_PINNED_COMMIT);
  assert.equal(summary.hexdns_source.version, HEXDNS_PINNED_VERSION);
  assert.equal(summary.contains_live_hexdns_evidence, false);
  assert.equal(summary.application_record_contract.dedicated_contract_found, false);
  assert.equal(summary.application_record_contract.generic_record_crud_substitute_allowed, false);

  assert.equal(diff.current_pinned_snapshot.commit, HEXDNS_PINNED_COMMIT);
  assert.equal(diff.semantic_result.application_record_contract_added, false);
  assert.equal(diff.required_hexshield_updates.some((entry) => entry.change.includes("Agent DNS-01 publication")), true);

  assert.match(snapshot, new RegExp(HEXDNS_PINNED_COMMIT));
  assert.match(snapshot, /Generic HexDNS record CRUD.*not accepted as substitutes/);
  assert.doesNotMatch(snapshot, new RegExp(HEXDNS_TEST_FIXTURE_DNS01_VALUE));
  assertNoSensitiveLeak({ fixture, summary, diff, snapshot });
});

test("pinned scenario fixture covers all required negative and failure cases", async () => {
  const fixture = JSON.parse(await readFile(pinnedFixturePath, "utf8"));
  for (const scenarioName of HEXDNS_PINNED_CONTRACT_SCENARIOS) {
    assert.ok(
      fixture.scenarios.some((scenario) => scenario.name === scenarioName),
      `missing pinned scenario ${scenarioName}`,
    );
  }

  const propagationPending = fixture.scenarios.find((scenario) => scenario.name === "propagation_pending");
  assert.equal(propagationPending.propagated, false);
  assert.equal(propagationPending.hexshield_treats_as_pass, false);

  const siblingPreservation = fixture.scenarios.find((scenario) => scenario.name === "cleanup_exact_value_sibling_preservation");
  assert.equal(siblingPreservation.manual_txt_siblings_preserved, true);

  const intentRecorded = fixture.scenarios.find((scenario) => scenario.name === "present_agent_intent_recorded");
  assert.equal(intentRecorded.http_status, 202);
  assert.equal(intentRecorded.provider_status, "intent_recorded");
  assert.equal(intentRecorded.contains_live_hexdns_evidence, false);

  const agentRequired = fixture.scenarios.find((scenario) => scenario.name === "present_agent_delivery_required");
  assert.equal(agentRequired.expected_result, "BLOCKED_EXTERNAL");
  assert.equal(agentRequired.error_code, "ACME_DNS01_AGENT_REQUIRED");

  const applicationRecordContract = fixture.application_record_contract;
  assert.equal(applicationRecordContract.dedicated_contract_found, false);
  assert.equal(applicationRecordContract.generic_record_crud_substitute_allowed, false);
  assert.equal(applicationRecordContract.feature_flag, "HEXDNS_APPLICATION_RECORDS_ENABLED=false");
});

test("pinned contract fixture uses a deterministic DNS-01-shaped test value only in executable tests", () => {
  assert.equal(HEXDNS_TEST_FIXTURE_DNS01_VALUE.length, 43);
  assert.match(HEXDNS_TEST_FIXTURE_DNS01_VALUE, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(HEXDNS_TEST_FIXTURE_TOKEN, "[REDACTED]");
});

test("contract request payloads use Manager API paths, idempotency, and redacted results", async () => {
  const fetcher = createMockFetch([
    jsonResponse({ status: "created", value: HEXDNS_CONTRACT_REQUESTS.present.value }),
    jsonResponse({ propagated: true, expected_value: HEXDNS_CONTRACT_REQUESTS.check.expectedValue }),
    jsonResponse({ removed: 1, value: HEXDNS_CONTRACT_REQUESTS.cleanup.value }),
    jsonResponse({ cleanedRecords: 2 }),
  ]);
  const provider = createContractHexDnsProvider(HEXDNS_CONTRACT_CONFIG, { fetchImpl: fetcher });

  const present = await provider.present(HEXDNS_CONTRACT_REQUESTS.present);
  const check = await provider.check(HEXDNS_CONTRACT_REQUESTS.check);
  const cleanup = await provider.cleanup(HEXDNS_CONTRACT_REQUESTS.cleanup);
  const cleanupStale = await provider.cleanupStale(HEXDNS_CONTRACT_REQUESTS.cleanupStale);

  assertNoSensitiveLeak({ present, check, cleanup, cleanupStale });

  assertCall(fetcher.calls[0], "POST", "/present", "contract-present-request");
  assert.deepEqual(JSON.parse(fetcher.calls[0].options.body), {
    zone: "example.test.",
    fqdn: "service.example.test.",
    challenge_fqdn: "_acme-challenge.service.example.test.",
    value: HEXDNS_CONTRACT_REQUESTS.present.value,
    ttl: 60,
    request_id: "contract-present-request",
  });

  assertCall(fetcher.calls[1], "POST", "/check", "contract-check-request");
  assert.deepEqual(JSON.parse(fetcher.calls[1].options.body), {
    zone: "example.test.",
    challenge_fqdn: "_acme-challenge.service.example.test.",
    expected_value: HEXDNS_CONTRACT_REQUESTS.check.expectedValue,
    timeout_seconds: 120,
    request_id: "contract-check-request",
  });

  assertCall(fetcher.calls[2], "POST", "/cleanup", "contract-cleanup-request");
  assert.deepEqual(JSON.parse(fetcher.calls[2].options.body), {
    zone: "example.test.",
    challenge_fqdn: "_acme-challenge.service.example.test.",
    value: HEXDNS_CONTRACT_REQUESTS.cleanup.value,
    request_id: "contract-cleanup-request",
  });

  assertCall(fetcher.calls[3], "POST", "/cleanup-stale", "contract-cleanup-stale-request");
  assert.deepEqual(JSON.parse(fetcher.calls[3].options.body), {
    zone: "example.test.",
    older_than_seconds: 3600,
    request_id: "contract-cleanup-stale-request",
  });
});

test("contract preserves Agent intent-recorded response without claiming live proof", async () => {
  const fetcher = createMockFetch([
    jsonResponse({
      status: "awaiting_agent_publication",
      providerStatus: "intent_recorded",
      publicationState: "awaiting_agent_publication",
      value: HEXDNS_CONTRACT_REQUESTS.present.value,
    }, { status: 202 }),
  ]);
  const provider = createContractHexDnsProvider(HEXDNS_CONTRACT_CONFIG, { fetchImpl: fetcher });

  const present = await provider.present(HEXDNS_CONTRACT_REQUESTS.present);

  assert.equal(present.operation, "present");
  assert.equal(present.status, "awaiting_agent_publication");
  assert.equal(present.providerStatus, "intent_recorded");
  assert.equal(present.publicationState, "awaiting_agent_publication");
  assert.equal(present.agentPublicationPending, true);
  assert.equal(present.containsLiveHexDnsEvidence, false);
  assertNoSensitiveLeak({ present });
});

test("contract maps Agent-delivery-required denial to a distinct external gate", async () => {
  const fetcher = createMockFetch([
    jsonResponse({
      code: "ACME_DNS01_AGENT_REQUIRED",
      message: "ACME DNS-01 provider mutation requires the fenced Agent delivery path",
      value: HEXDNS_CONTRACT_REQUESTS.present.value,
      token: HEXDNS_TEST_FIXTURE_TOKEN,
    }, { status: 409 }),
  ]);
  const provider = createContractHexDnsProvider(HEXDNS_CONTRACT_CONFIG, { fetchImpl: fetcher });

  await assert.rejects(
    () => provider.present(HEXDNS_CONTRACT_REQUESTS.present),
    (error) => {
      assert.ok(error instanceof HexDnsAdapterError);
      assert.equal(error.code, "hexdns_dns01_agent_delivery_required");
      assert.equal(error.status, 409);
      assert.equal(error.retryable, false);
      assert.equal(error.details.managerCode, "ACME_DNS01_AGENT_REQUIRED");
      assert.equal(error.details.externalGate, "hexdns_agent_dns01_publication");
      assert.equal(error.details.blockedExternal, true);
      assertNoSensitiveLeak(error.toJSON());
      return true;
    },
  );
});

test("contract rejects broad DNS scopes from capabilities responses", async () => {
  const fetcher = createMockFetch([
    jsonResponse({
      ...HEXDNS_CONTRACT_CAPABILITIES_RESPONSE,
      scopes: [...HEXDNS_CONTRACT_REQUIRED_SCOPES, "records:write"],
    }),
  ]);
  const provider = createContractHexDnsProvider(HEXDNS_CONTRACT_CONFIG, {
    fetchImpl: fetcher,
    checkMaxAttempts: 1,
  });

  await assert.rejects(
    () => provider.capabilities(),
    (error) => {
      assert.equal(error.code, "provider_capabilities_invalid");
      assert.doesNotMatch(JSON.stringify(error.toJSON()), /contract-token-fragment/);
      return true;
    },
  );
});

test("contract maps Manager API HTTP errors to typed redacted errors", async () => {
  for (const errorCase of HEXDNS_CONTRACT_ERROR_CASES) {
    const fetcher = createMockFetch([
      jsonResponse({
        error: "contract failure",
        value: HEXDNS_CONTRACT_REQUESTS.present.value,
        token: HEXDNS_TEST_FIXTURE_TOKEN,
      }, { status: errorCase.status }),
    ]);
    const provider = createContractHexDnsProvider(HEXDNS_CONTRACT_CONFIG, { fetchImpl: fetcher });

    await assert.rejects(
      () => provider.present(HEXDNS_CONTRACT_REQUESTS.present),
      (error) => {
        assert.ok(error instanceof HexDnsAdapterError);
        assert.equal(error.code, errorCase.expectedCode);
        assert.equal(error.status, errorCase.status);
        assert.equal(error.retryable, errorCase.retryable);
        assertNoSensitiveLeak(error.toJSON());
        return true;
      },
    );
  }
});

test("contract treats propagated false as retryable failed self-check", async () => {
  const fetcher = createMockFetch([
    jsonResponse({
      propagated: false,
      expected_value: HEXDNS_CONTRACT_REQUESTS.check.expectedValue,
    }),
  ]);
  const provider = createContractHexDnsProvider(HEXDNS_CONTRACT_CONFIG, {
    fetchImpl: fetcher,
    checkMaxAttempts: 1,
  });

  await assert.rejects(
    () => provider.check(HEXDNS_CONTRACT_REQUESTS.check),
    (error) => {
      assert.equal(error.code, "hexdns_dns01_not_propagated");
      assert.equal(error.status, 200);
      assert.equal(error.retryable, true);
      assertNoSensitiveLeak(error.toJSON());
      return true;
    },
  );
});

test("contract redacts network failure messages before error JSON leaves adapter", async () => {
  const fetcher = async () => {
    throw new Error(
      `network failure ${HEXDNS_TEST_FIXTURE_TOKEN} ${HEXDNS_CONTRACT_REQUESTS.present.value}`,
    );
  };
  const provider = createContractHexDnsProvider(HEXDNS_CONTRACT_CONFIG, { fetchImpl: fetcher });

  await assert.rejects(
    () => provider.present(HEXDNS_CONTRACT_REQUESTS.present),
    (error) => {
      assert.equal(error.code, "hexdns_request_failed");
      assert.equal(error.retryable, true);
      assertNoSensitiveLeak(error.toJSON());
      return true;
    },
  );
});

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

function createContractHexDnsProvider(config, options = {}) {
  return createHexDnsProvider(config, {
    token: HEXDNS_TEST_FIXTURE_TOKEN,
    ...options,
  });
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

function assertCall(call, method, path, idempotencyKey) {
  assert.equal(call.url, `${HEXDNS_CONTRACT_CONFIG.manager_api_url}${HEXDNS_CONTRACT_BASE_PATH}${path}`);
  assert.equal(call.options.method, method);
  assert.equal(call.options.headers.authorization, `Bearer ${HEXDNS_TEST_FIXTURE_TOKEN}`);
  if (idempotencyKey) {
    assert.equal(call.options.headers["Idempotency-Key"], idempotencyKey);
  } else {
    assert.equal(call.options.headers["Idempotency-Key"], undefined);
  }
}

function assertNoSensitiveLeak(value) {
  const text = JSON.stringify(value);
  assert.doesNotMatch(text, new RegExp(HEXDNS_TEST_FIXTURE_DNS01_VALUE));
  assert.doesNotMatch(text, /scoped-token-placeholder/);
  assert.doesNotMatch(text, /Authorization:\s*Bearer/i);
  assert.doesNotMatch(text, /Bearer\s+(?!\[REDACTED\])/i);
}
