export async function requestOwnedApplicationRecordRemoval(client, request) {
  if (!client?.enabled || typeof client.RequestApplicationRecordRemoval !== "function") {
    throw Object.assign(new Error("HexDNS explicit application-record removal is unavailable"), {
      code: "hexdns_application_record_removal_unavailable",
      retryable: false,
    });
  }
  return client.RequestApplicationRecordRemoval(request);
}

export async function readOwnedApplicationRecordTombstone(client, changeId) {
  if (!client?.enabled || typeof client.GetApplicationRecordTombstone !== "function") {
    throw Object.assign(new Error("HexDNS application-record tombstone is unavailable"), {
      code: "hexdns_application_record_tombstone_unavailable",
      retryable: false,
    });
  }
  return client.GetApplicationRecordTombstone(changeId);
}

function canonical(value) {
  return typeof value === "string" ? value.toLowerCase().replace(/\.$/u, "") : "";
}

export function verifyRemovalTombstone(request, removal, proof) {
  const invalid = () => {
    throw Object.assign(new Error("HexDNS removal evidence does not match the approved publication"), {
      code: "hexdns_application_record_tombstone_mismatch", retryable: false,
    });
  };
  const normalize = value => request.recordType === "CNAME" ? canonical(value) : value;
  const expected = new Set(request.expectedValues.map(normalize));
  const submitted = removal.raw?.sourceGeneration;
  if (!proof || !removal.changeId || proof.changeId !== removal.changeId ||
    !Number.isSafeInteger(submitted) || submitted < 1 || !Number.isSafeInteger(proof.sourceGeneration) ||
    proof.applicationId !== request.applicationId || proof.applicationGeneration !== request.applicationGeneration ||
    !canonical(request.fqdn) || canonical(proof.fqdn) !== canonical(request.fqdn) ||
    proof.recordType !== request.recordType || proof.expectedTtl !== request.expectedTtl ||
    proof.correlationId !== request.correlationId || !request.correlationId ||
    !Array.isArray(proof.expectedValues) || !expected.size || expected.size !== request.expectedValues.length ||
    proof.expectedValues.length !== expected.size || !proof.expectedValues.every(v => expected.delete(normalize(v)))) invalid();
  if (proof.removed === false && proof.status === "pending_observation" &&
    proof.sourceGeneration === submitted && proof.observedAt === "" &&
    proof.evidenceReference === "zone_change_set:" + removal.changeId) return false;
  if (proof.removed !== true || proof.status !== "authoritatively_removed" ||
    proof.sourceGeneration <= submitted || typeof proof.observedAt !== "string" ||
    !Number.isFinite(Date.parse(proof.observedAt)) || Date.parse(proof.observedAt) > Date.now() ||
    !/^zone_observed_state:[A-Za-z0-9._:-]+$/u.test(proof.evidenceReference)) invalid();
  return true;
}
