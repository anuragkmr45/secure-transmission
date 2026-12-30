---
title: ACME DNS-01 cleanup request replay guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Cleanup Request Replay Guard Evidence

Source commit: `9cf2c5e956e1e222651097802cef499de8c593d2`

## Summary

Manager ACME DNS-01 intent stores now ignore retained cleanup-request replay
rows when future cleanup proof fragments are present. A corrupted
`cleanup_requested` or `cleanup_desired` row with `cleanup_delivered_at` or
`cleaned_at` no longer returns as a valid replayed cleanup intent.

The seed and PostgreSQL store paths share the same cleanup-request replay
predicate: retained present-observation proof must exist, `cleanup_requested_at`
must be present, and cleanup-delivery/cleaned markers must still be absent.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/store/acme_dns01_intent.go` | `edeb7b1e205b22b5d5a45800fba31d002a6cb0aa0b0ac7a6ab4395cf599d8131` |
| `services/manager-api/internal/store/acme_dns01_intent_postgres.go` | `e75f3c709ba1fa005c88a7e717986816339c65768efd34e905c76522b20eea08` |
| `services/manager-api/internal/store/acme_dns01_intent_test.go` | `85bbb34d2c5190d9ca89e83f3c3b5958d34a2c15552a7b58ebbfe7df0a8094c9` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentCleanupRequestedReplayRejectsFutureCleanupProof -count=1` failed because a retained `cleanup_requested` row with `cleanup_delivered_at` replayed as valid cleanup intent evidence.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentCleanupRequestedReplayRejectsFutureCleanupProof -count=1`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01Status|TestACMEDNS01.*Proof|TestACMEDNS01ChallengeIntent.*Cleanup|TestACMEDNS01ChallengeIntentLifecycleRequiresRetainedAgentPublicationProof|TestACMEDNS01ChallengeIntentMarkStaleCleanupRequestedSelectsObservedProofs' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate checker failed stale for the changed ACME
DNS-01 store material before the manifest repin, then passed after
`hexdns_commit_sha` was updated to
`9cf2c5e956e1e222651097802cef499de8c593d2`.

## Cleanup

Post-test cleanup audit found no audited transient workspace artifacts and no
project-scoped `lab_` or `hexdns` containers, volumes, or images.

## Remaining Gates

This is bounded Manager store source-test and candidate-pin evidence only. It
does not prove production DNS/VIP/independent observation, clean-target
`HDNS-T0398`, external acceptance, UAT, release, production, or GA readiness.
`HDNS-B0018` and `HDNS-S005` remain In Progress.
