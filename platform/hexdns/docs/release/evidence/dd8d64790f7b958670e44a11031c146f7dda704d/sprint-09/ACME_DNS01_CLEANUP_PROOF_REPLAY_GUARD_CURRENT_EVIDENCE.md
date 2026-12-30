---
title: ACME DNS-01 cleanup proof replay guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Cleanup Proof Replay Guard Evidence

Source commit: `3f79aa2fa0317bd7d43a3a17592955659bbaa81b`

## Summary

The in-memory ACME DNS-01 durable intent store now requires the retained cleanup
delivery proof chain before replaying an already-`cleaned` intent from
`MarkACMEDNS01ChallengeIntentsCleaned`.

Before this fix, a corrupted retained seed-store row with `status=cleaned` but a
missing desired generation could be returned as a successful cleaned replay.
That could let a cleanup path report `cleanup_observed` from a terminal label
instead of the required retained proof chain. The PostgreSQL store already
filtered cleaned replays through the same proof requirements; this source slice
aligns the seed-store behavior.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/store/acme_dns01_intent.go` | `edeb7b1e205b22b5d5a45800fba31d002a6cb0aa0b0ac7a6ab4395cf599d8131` |
| `services/manager-api/internal/store/acme_dns01_intent_test.go` | `85bbb34d2c5190d9ca89e83f3c3b5958d34a2c15552a7b58ebbfe7df0a8094c9` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Expected-red before the implementation fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentMarkCleanedRequiresCleanupDeliveryProof -count=1 -v` failed because a corrupt `cleaned` replay was returned with `Replayed=true`.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntentMarkCleanedRequiresCleanupDeliveryProof|TestACMEDNS01ChallengeIntentMarkCleanupRequestedRequiresObservedProof|TestACMEDNS01ChallengeIntentMarkStaleCleanupRequestedSelectsObservedProofs' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01Status|TestACMEDNS01.*Proof|TestACMEDNS01Cleanup' -count=1 -v`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

The HexShield integration-candidate manifest was repinned to source commit
`3f79aa2fa0317bd7d43a3a17592955659bbaa81b` because
`services/manager-api/internal/store/acme_dns01_intent.go` is reviewed
candidate material. `python3 scripts/quality/check_hexshield_contract_candidate.py`
passes after the repin.

## Cleanup

Post-test cleanup audit found no audited transient workspace artifacts and no
project-scoped `lab_` or `hexdns` containers, volumes, or images.

## Remaining Gates

This is bounded Manager seed-store/API source-test and HexShield candidate-pin
evidence only. It does not prove production DNS/VIP/independent observation,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
