---
title: ACME DNS-01 status scope-mask evidence
status: current-source evidence
updated: 2026-07-26
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# ACME DNS-01 Status Scope Mask

Source commit `52e04b0721b78b6bbdda1a5281491c86b180e63f` hardens
`GET /api/v1/integrations/acme-dns01/status/{intentId}` so an API token with
`dns01:read` for one zone cannot distinguish a retained ACME DNS-01 intent in a
different zone from a missing opaque status handle.

Before the fix, a scoped DNS-01 API token polling an out-of-scope retained
intent received `403 ACME_DNS01_ZONE_FORBIDDEN`, proving the intent existed in
another zone. The fixed handler masks this API-token-only zone-scope miss as the
same generic `404 NOT_FOUND` shape used for a missing intent ID, while retaining
ordinary permission denials for callers that lack `dns01:read`.

The regression test seeds an encrypted durable ACME DNS-01 challenge intent in
`services.internal.`, polls it with a token scoped only to `corp.internal.`, and
asserts that the response does not expose the intent ID, challenge FQDN, zone
name, or `ACME_DNS01_ZONE_FORBIDDEN` code.

Because `services/manager-api/internal/api/acme_dns01.go` and its test are
reviewed material and `acme_dns01.go` is a HexShield candidate material path,
the reviewed material hashes and
`evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`
`hexdns_commit_sha` were refreshed to source commit
`52e04b0721b78b6bbdda1a5281491c86b180e63f`.

## Verification

Expected-red result before the fix:

```bash
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01StatusMasksOutOfScopeIntentForAPIToken -count=1 -v
```

Failed with `403/ACME_DNS01_ZONE_FORBIDDEN`, confirming the out-of-zone status
handle existence leak.

Passing verification after the fix:

```bash
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01StatusMasksOutOfScopeIntentForAPIToken -count=1 -v
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(Status|ManagedZoneAgentPublicationJourney|PresentReplaysRetainedPendingIntentStatuses|CleanupRecordsDurableIntent|CleanupStaleRecordsDurableIntents|CheckRecordsObservedIntent|CheckRecordsExpiredIntent)' -count=1 -v
make test-manager
make fmt-check
make docs-check
make contract-check-strict
make tracker-check
make secret-scan
python3 scripts/quality/update_active_execution_index.py --validate-only
git diff --check
```

All listed commands passed after the source and evidence-sync changes.

## Remaining Gates

This is bounded Manager API source and test evidence. It does not prove
production PowerDNS/PostgreSQL/dnsdist/VIP behavior, production independent
authoritative observation, external SecureCommKit or HexShield acceptance, UAT,
clean-target `HDNS-T0398`, release, production, or GA readiness. `HDNS-B0018`
remains In Progress.
