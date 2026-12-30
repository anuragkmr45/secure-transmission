---
title: ACME DNS-01 observed proof replay evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Observed Proof Replay Evidence

Source commit: `0f783efe7234fe18901bc3d198985635b7b3f920`

## Summary

The ACME DNS-01 durable intent stores now replay an already-`observed` intent as
retained Agent proof only when the row still carries the required publication
and observation proof chain: positive desired generation, valid delivery
identity, Agent acknowledgement timestamp, observation-pending timestamp, and
observed timestamp.

Before this fix, a repeated propagation check after the first successful
authoritative observation could return authoritative DNS proof while losing
`retainedAgentIntentObserved` evidence because `MarkACMEDNS01ChallengeIntentsObserved`
treated already-observed rows as a no-op. The seed and PostgreSQL stores now
return retained observed rows as `Replayed=true`, while corrupted retained rows
without the Agent publication proof chain are ignored.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/acme_dns01_test.go` | `ff1e7992666f723189c6c72fb49702ae300a1d3b8bf763d875c0ca8b10672852` |
| `services/manager-api/internal/store/acme_dns01_intent.go` | `edeb7b1e205b22b5d5a45800fba31d002a6cb0aa0b0ac7a6ab4395cf599d8131` |
| `services/manager-api/internal/store/acme_dns01_intent_postgres.go` | `e75f3c709ba1fa005c88a7e717986816339c65768efd34e905c76522b20eea08` |
| `services/manager-api/internal/store/acme_dns01_intent_test.go` | `85bbb34d2c5190d9ca89e83f3c3b5958d34a2c15552a7b58ebbfe7df0a8094c9` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Expected-red before the implementation fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01CheckRecordsObservedIntentAfterAuthoritativeProof -count=1` failed because the replayed authoritative check returned `retainedAgentIntentObserved=false`.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01CheckRecordsObservedIntentAfterAuthoritativeProof -count=1`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentMarkObservedRecordsOnlyPendingMatchingProof -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

The HexShield integration-candidate checker failed stale for
`services/manager-api/internal/store/acme_dns01_intent.go` and
`services/manager-api/internal/store/acme_dns01_intent_postgres.go` before the
manifest repin, then passed after `hexdns_commit_sha` was updated to
`0f783efe7234fe18901bc3d198985635b7b3f920`.

## Cleanup

Post-test cleanup audit found no audited transient workspace artifacts and no
project-scoped `lab_` or `hexdns` containers, volumes, or images.

## Remaining Gates

This is bounded Manager store/API source-test and HexShield candidate-pin
evidence only. It does not prove production DNS/VIP/independent observation,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
