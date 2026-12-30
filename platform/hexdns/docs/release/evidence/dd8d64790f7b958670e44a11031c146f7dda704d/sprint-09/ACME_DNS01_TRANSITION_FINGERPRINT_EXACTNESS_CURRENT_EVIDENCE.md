---
title: ACME DNS-01 transition fingerprint exactness evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Transition Fingerprint Exactness Evidence

Source commit: `f9b355d3f96bf0aa1d5cda205001d7026547c544`

## Summary

Manager ACME DNS-01 retained intent transition scope now requires exact TXT
value fingerprint input. Direct SeedStore and PostgresStore observed, expired,
cleanup-requested and cleaned transition paths reject padded fingerprints before
retained intent mutation, audit write or transition replay.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/store/acme_dns01_intent.go` | `09320f2055a647e599645db9cbce5b5b79fbb72490a0fb4a434387e4f959340d` |
| `services/manager-api/internal/store/acme_dns01_intent_postgres.go` | `f21501ecd961fa7009652aa14120bb86ff814aab9b0851a621bdc44b1c4d9be6` |
| `services/manager-api/internal/store/acme_dns01_intent_test.go` | `2ed0aa3363b76b39a5c5cdee6ca6e8f197045a1f453f96db8d7d0d54e434a4ad` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `d87936b2d4bdbeab88abc8a3eab2a42fdaf29872d9bc7b8b99915fcfe67bfbc6` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/store/acme_dns01_intent_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentMarkObservedRejectsPaddedFingerprint -count=1 -v` failed because a padded observed fingerprint matched retained proof and mutated the retained intent to observed.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/store/acme_dns01_intent.go services/manager-api/internal/store/acme_dns01_intent_postgres.go services/manager-api/internal/store/acme_dns01_intent_test.go`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntentMark(ObservedRejectsPaddedFingerprint|ObservedRecordsOnlyPendingMatchingProof|ObservedRequiresCanonicalAgentProofTimestamps|ObservedRequiresAgentPublicationTimestampOrder|CleanupRequestedRequiresPresentObservationTimestampOrder|CleanedRequiresCleanupTimestampOrder)' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(Present|Status|Cleanup)' -count=1 -v`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/validate_tracker.py`
- `python3 scripts/quality/update_active_execution_index.py --validate-only`

`make contract-check-strict` failed before the HexShield manifest repin with
the expected stale-candidate diagnostic for
`services/manager-api/internal/store/acme_dns01_intent.go` and
`services/manager-api/internal/store/acme_dns01_intent_postgres.go`. After
`evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was repinned
to source commit `f9b355d3f96bf0aa1d5cda205001d7026547c544`, the strict
contract gate passed.

## Cleanup

Cleanup audit found no transient repo cache artifacts, no containers and no
Docker volumes before the source commit.

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager store source-test and HexShield
candidate-pin hardening only. It does not prove production DNS/VIP behavior,
production independent observer evidence, production PostgreSQL/PowerDNS proof,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
