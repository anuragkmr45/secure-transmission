import test from "node:test";
import assert from "node:assert/strict";
import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createHexDnsApplicationRecordsClient } from "../internal/integrations/hexdns/application-records.js";
import { verifyRemovalTombstone } from "../internal/integrations/hexdns/application-record-removal.js";

test("retirement binds later authoritative proof to the exact removal request", () => {
  const request = removalRequest();
  const removal = { changeId: "c1", raw: { sourceGeneration: 3 } };
  const proof = {
    ...request, changeId: "c1", sourceGeneration: 4, status: "authoritatively_removed", removed: true,
    observedAt: "2025-02-01T01:02:03Z", evidenceReference: "zone_observed_state:s1",
  };
  assert.equal(verifyRemovalTombstone(request, removal, proof), true);
  assert.equal(verifyRemovalTombstone(request, removal, {
    ...proof, removed: false, status: "pending_observation", observedAt: "",
    sourceGeneration: 3, evidenceReference: "zone_change_set:c1",
  }), false);
  for (const mismatch of [
    { changeId: "c2" }, { applicationId: "other" }, { applicationGeneration: "3" }, { sourceGeneration: 3 },
    { expectedTtl: 120 }, { expectedValues: ["10.20.30.41"] }, { fqdn: "other.example.test." },
    { correlationId: "unrelated" }, { recordType: "AAAA" }, { observedAt: "invalid" },
    { observedAt: "2999-01-01T00:00:00Z" }, { evidenceReference: "zone_change_set:c1" },
    { removed: false }, { status: "pending_observation" },
  ]) {
    assert.throws(() => verifyRemovalTombstone(request, removal, { ...proof, ...mismatch }),
      { code: "hexdns_application_record_tombstone_mismatch" });
  }
});

test("HexDNS retirement client sends exact owned RRset removal and waits for retained tombstone", async () => {
  const directory = await mkdtemp(join(tmpdir(), "hexshield-hexdns-removal-"));
  const tokenFile = join(directory, "reader.token");
  await writeFile(tokenFile, "scoped-application-record-token", { mode: 0o600 });
  await chmod(tokenFile, 0o600);
  const calls = [];
  const responses = [
    response({
      requestId: "request-remove-1",
      changeId: "change-remove-1",
      contractVersion: "hexdns-hexshield-application-record-v1",
      applicationId: "11111111-1111-4111-8111-111111111111",
      sourceGeneration: 12,
      removalStatus: "desired_absence_recorded",
      retired: false,
    }, 202),
    response({
      applicationId: "11111111-1111-4111-8111-111111111111",
      applicationGeneration: "4",
      fqdn: "finance.example.test.",
      recordType: "A",
      expectedValues: ["10.20.30.40"],
      expectedTtl: 60,
      changeId: "change-remove-1",
      sourceGeneration: 13,
      status: "authoritatively_removed",
      removed: true,
      observedAt: "2026-08-09T12:01:00.000Z",
      correlationId: "corr-remove-1",
      evidenceReference: "zone_observed_state:observation-1",
    }),
  ];
  const client = createHexDnsApplicationRecordsClient({
    enabled: true,
    tokenFile,
    fetchImpl: async (url, options) => {
      calls.push({ url, options });
      return responses.shift();
    },
  });
  try {
    const removal = await client.RequestApplicationRecordRemoval(removalRequest());
    assert.equal(removal.changeId, "change-remove-1");
    assert.equal(calls[0].url, "/api/v1/integrations/hexshield/application-record-removals");
    assert.equal(calls[0].options.headers["Idempotency-Key"], "retire-app-4");
    const sent = JSON.parse(calls[0].options.body);
    assert.deepEqual(sent.expectedValues, ["10.20.30.40"]);
    assert.equal(sent.expectedTtl, 60);
    assert.equal(Object.hasOwn(sent, "values"), false);

    const tombstone = await client.GetApplicationRecordTombstone(removal.changeId);
    assert.equal(tombstone.removed, true);
    assert.equal(tombstone.containsLiveHexDnsEvidence, true);
    assert.equal(calls[1].url, "/api/v1/integrations/hexshield/application-records/change-remove-1/tombstone");
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("HexDNS retirement client rejects empty or non-approved removal values before mutation", async () => {
  const directory = await mkdtemp(join(tmpdir(), "hexshield-hexdns-removal-invalid-"));
  const tokenFile = join(directory, "reader.token");
  await writeFile(tokenFile, "scoped-application-record-token", { mode: 0o600 });
  await chmod(tokenFile, 0o600);
  let called = false;
  const client = createHexDnsApplicationRecordsClient({
    enabled: true,
    tokenFile,
    fetchImpl: async () => {
      called = true;
      return response({});
    },
  });
  try {
    await assert.rejects(
      () => client.RequestApplicationRecordRemoval({ ...removalRequest(), expectedValues: [] }),
      (error) => error.code === "hexdns_application_record_removal_values_invalid",
    );
    assert.equal(called, false);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

function removalRequest() {
  return {
    serviceIdentity: "hexshield-control-plane",
    applicationId: "11111111-1111-4111-8111-111111111111",
    applicationGeneration: "4",
    applicationOwner: "platform-owner",
    environment: "prod",
    site: "site-a",
    zone: "example.test.",
    fqdn: "finance.example.test.",
    recordType: "A",
    expectedValues: ["10.20.30.40"],
    expectedTtl: 60,
    gatewayClusterId: "gateway-a",
    approvedGatewayVIPs: ["10.20.30.40"],
    correlationId: "corr-remove-1",
    requestExpiresAt: "2026-08-09T12:15:00.000Z",
    approvalContext: {
      approvalId: "approval-1",
      approvedBy: "security-operator",
      approvedAt: "2026-08-09T11:59:00.000Z",
      reason: "approved application retirement",
    },
    idempotencyKey: "retire-app-4",
  };
}

function response(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => "application/json" },
    async json() { return body; },
  };
}
