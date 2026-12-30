---
title: ACME DNS-01 expired proof fragment guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Expired Proof Fragment Guard Evidence

Source commit: `9fa897342de460adce289b8bcbab11b8134b6341`

## Summary

Manager ACME DNS-01 status serialization now treats terminal expired, failed,
or ambiguous rows with retained cleanup-progress fragments as ambiguous. An
expired row with a cleanup request marker no longer reports `expired` together
with cleanup progress.

The ACME DNS-01 intent stores also stop replaying corrupted expired rows that
retain observed or cleanup proof fragments. Expired replay remains available for
clean expired rows that retain pending Agent publication evidence but no
authoritative observation or cleanup lifecycle proof.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/acme_dns01.go` | `3389349c11eeed5e5be7446acfdc39e385e85127e21cec45ad1fbbab1a87ebc6` |
| `services/manager-api/internal/api/acme_dns01_test.go` | `ff1e7992666f723189c6c72fb49702ae300a1d3b8bf763d875c0ca8b10672852` |
| `services/manager-api/internal/store/acme_dns01_intent.go` | `edeb7b1e205b22b5d5a45800fba31d002a6cb0aa0b0ac7a6ab4395cf599d8131` |
| `services/manager-api/internal/store/acme_dns01_intent_postgres.go` | `e75f3c709ba1fa005c88a7e717986816339c65768efd34e905c76522b20eea08` |
| `services/manager-api/internal/store/acme_dns01_intent_test.go` | `85bbb34d2c5190d9ca89e83f3c3b5958d34a2c15552a7b58ebbfe7df0a8094c9` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof -count=1` failed because an expired status exposed cleanup progress.
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentMarkObservedIgnoresExpiredPendingIntent -count=1` failed because a corrupted expired replay was returned as valid retained evidence.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof -count=1`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentMarkObservedIgnoresExpiredPendingIntent -count=1`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01Status|TestACMEDNS01.*Proof|TestACMEDNS01CheckRecordsExpiredIntentAfterPropagationFailure|TestACMEDNS01ChallengeIntent.*Expired|TestACMEDNS01ChallengeIntentLifecycleRequiresRetainedAgentPublicationProof' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate checker failed stale for the changed ACME
DNS-01 API and store material before the manifest repin, then passed after
`hexdns_commit_sha` was updated to
`9fa897342de460adce289b8bcbab11b8134b6341`.

## Cleanup

Post-test cleanup audit found no audited transient workspace artifacts and no
project-scoped `lab_` or `hexdns` containers, volumes, or images.

## Remaining Gates

This is bounded Manager API/store source-test and candidate-pin evidence only.
It does not prove production DNS/VIP/independent observation, clean-target
`HDNS-T0398`, external acceptance, UAT, release, production, or GA readiness.
`HDNS-B0018` and `HDNS-S005` remain In Progress.
