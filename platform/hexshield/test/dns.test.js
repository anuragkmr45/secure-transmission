import { test } from "node:test";
import assert from "node:assert/strict";

import {
  assertDns01PresentRequest,
  createMockDnsProvider,
  DnsProviderError,
  validateDns01PresentRequest,
  validateDnsProvider,
  validateDnsProviderCapabilities,
} from "../internal/dns/provider.js";

test("mock DNS provider satisfies the HexShield provider contract", async () => {
  const provider = createMockDnsProvider();
  const validation = validateDnsProvider(provider);
  const capabilities = await provider.capabilities();

  assert.equal(validation.valid, true);
  assert.equal(capabilities.provider, "mock-dns");
  assert.deepEqual(capabilities.scopes, ["dns01"]);
  assert.ok(capabilities.operations.includes("present"));
  assert.ok(capabilities.operations.includes("cleanupStale"));
  assert.deepEqual(capabilities.recordTypes, ["TXT"]);
});

test("DNS-01 present/check/cleanup uses TXT-only _acme-challenge records", async () => {
  const provider = createMockDnsProvider();
  const challengeValue = "challenge-value-fragment";

  const present = await provider.present({
    challengeFqdn: "_acme-challenge.service.example.test",
    value: challengeValue,
    ttl: 120,
    idempotencyKey: "dns01-idempotency-key",
  });

  assert.equal(present.ok, true);
  assert.equal(present.recordType, "TXT");
  assert.equal(present.hasTxtValue, true);
  assert.equal(present.hasIdempotencyKey, true);
  assert.doesNotMatch(JSON.stringify(present), /challenge-value-fragment/);

  const check = await provider.check({
    challengeFqdn: "_acme-challenge.service.example.test",
    expectedValue: challengeValue,
  });

  assert.equal(check.propagated, true);

  const cleanup = await provider.cleanup({
    challengeFqdn: "_acme-challenge.service.example.test",
    value: challengeValue,
  });

  assert.equal(cleanup.removed, 1);

  const afterCleanup = await provider.check({
    challengeFqdn: "_acme-challenge.service.example.test",
    expectedValue: challengeValue,
  });

  assert.equal(afterCleanup.propagated, false);
});

test("DNS-01 validation rejects non-ACME names and non-TXT records", () => {
  const notAcme = validateDns01PresentRequest({
    challengeFqdn: "service.example.test",
    value: "challenge-value-fragment",
  });

  assert.equal(notAcme.valid, false);
  assertIssueCode(notAcme, "challenge_fqdn_not_acme");

  const notTxt = validateDns01PresentRequest({
    challengeFqdn: "_acme-challenge.service.example.test",
    value: "challenge-value-fragment",
    recordType: "A",
  });

  assert.equal(notTxt.valid, false);
  assertIssueCode(notTxt, "record_type_not_txt");
});

test("provider capabilities reject broad DNS admin scopes", () => {
  const validation = validateDnsProviderCapabilities({
    provider: "unsafe-provider",
    scopes: ["dns01", "zone:admin"],
    operations: ["capabilities", "present", "check", "cleanup", "cleanupStale"],
    recordTypes: ["TXT"],
  });

  assert.equal(validation.valid, false);
  assertIssueCode(validation, "scope_not_dns01");
  assertIssueCode(validation, "broad_scope_forbidden");
});

test("DNS provider errors redact raw TXT values", () => {
  const rawValue = "challenge-value-fragment";

  assert.throws(
    () => assertDns01PresentRequest({
      challengeFqdn: "service.example.test",
      value: rawValue,
    }),
    (error) => {
      assert.ok(error instanceof DnsProviderError);
      assert.equal(error.code, "dns01_present_request_invalid");
      assert.doesNotMatch(JSON.stringify(error.toJSON()), /challenge-value-fragment/);
      assert.match(JSON.stringify(error.toJSON()), /challenge_fqdn_not_acme/);
      return true;
    },
  );
});

test("mock cleanup preserves unrelated manual TXT values", async () => {
  const provider = createMockDnsProvider();
  const challengeFqdn = "_acme-challenge.service.example.test";
  const automationValue = "automation-value-fragment";
  const manualValue = "manual-value-fragment";

  await provider.seedManualTxt({
    challengeFqdn,
    value: manualValue,
  });
  await provider.present({
    challengeFqdn,
    value: automationValue,
  });

  const cleanup = await provider.cleanup({
    challengeFqdn,
    value: automationValue,
  });

  assert.equal(cleanup.removed, 1);
  assert.equal(cleanup.remainingValueCount, 1);

  const manualCheck = await provider.check({
    challengeFqdn,
    expectedValue: manualValue,
  });
  const automationCheck = await provider.check({
    challengeFqdn,
    expectedValue: automationValue,
  });

  assert.equal(manualCheck.propagated, true);
  assert.equal(automationCheck.propagated, false);
  assert.deepEqual(provider.snapshot(), [{
    challengeFqdn,
    valueCount: 1,
    automationOwnedCount: 0,
    manualValueCount: 1,
  }]);
});

test("mock cleanup-stale removes only stale automation-owned ACME TXT values", async () => {
  let current = new Date("2026-06-18T00:00:00Z");
  const provider = createMockDnsProvider({
    now: () => current,
  });
  const challengeFqdn = "_acme-challenge.service.example.test";

  await provider.seedManualTxt({
    challengeFqdn,
    value: "manual-value-fragment",
  });
  await provider.present({
    challengeFqdn,
    value: "automation-value-fragment",
  });

  current = new Date("2026-06-18T01:00:00Z");
  const cleanup = await provider.cleanupStale({
    zone: "example.test",
    olderThanSeconds: 300,
  });

  assert.equal(cleanup.removed, 1);
  assert.deepEqual(provider.snapshot(), [{
    challengeFqdn,
    valueCount: 1,
    automationOwnedCount: 0,
    manualValueCount: 1,
  }]);
});

function assertIssueCode(result, code) {
  assert.ok(
    result.issues.some((issue) => issue.code === code),
    `expected issue code ${code}; got ${JSON.stringify(result.issues)}`,
  );
}
