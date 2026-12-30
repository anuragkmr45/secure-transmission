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
