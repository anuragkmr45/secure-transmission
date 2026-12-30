---
title: ACME DNS-01 observed clean proof guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Observed Clean Proof Guard Evidence

Source commit: `f501c8d3f3a9f999ce7cbf744af065983815bf15`

## Summary

The ACME DNS-01 durable intent stores now require a clean retained proof chain
before marking an intent `observed` or replaying an already-observed intent as
valid retained observation proof.

The guard requires the normal Agent publication proof chain and additionally
rejects rows that carry cleanup or failure fragments: cleanup request,
cleanup generation, cleanup delivery, cleaned timestamp, failure code, or
failure reason. Seed and PostgreSQL implementations now share the same helper
semantics, and the PostgreSQL `SELECT` and guarded `UPDATE` predicates enforce
the same cleanup/failure absence before observation.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/store/acme_dns01_intent.go` | `edeb7b1e205b22b5d5a45800fba31d002a6cb0aa0b0ac7a6ab4395cf599d8131` |
| `services/manager-api/internal/store/acme_dns01_intent_postgres.go` | `e75f3c709ba1fa005c88a7e717986816339c65768efd34e905c76522b20eea08` |
| `services/manager-api/internal/store/acme_dns01_intent_test.go` | `85bbb34d2c5190d9ca89e83f3c3b5958d34a2c15552a7b58ebbfe7df0a8094c9` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntentMarkObservedRecordsOnlyPendingMatchingProof|TestACMEDNS01ChallengeIntentMarkObservedIgnoresExpiredPendingIntent|TestACMEDNS01ChallengeIntentMarkObservedRequiresCleanProof|TestACMEDNS01ChallengeIntentMarkExpiredRequiresCleanPendingProof' -count=1`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store ./internal/api -run 'ACMEDNS01|DNS01|HexShield' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

The HexShield integration-candidate checker failed stale for
`services/manager-api/internal/store/acme_dns01_intent.go` and
`services/manager-api/internal/store/acme_dns01_intent_postgres.go` before the
manifest repin, then passed after `hexdns_commit_sha` was updated to
`f501c8d3f3a9f999ce7cbf744af065983815bf15`.

## Cleanup

Post-test cleanup audit found no audited transient workspace artifacts and no
project-scoped `lab_` or `hexdns` containers, volumes, or images.

## Remaining Gates

This is bounded Manager store source-test and HexShield candidate-pin evidence
only. It does not prove production DNS/VIP/independent observation, clean-target
`HDNS-T0398`, external acceptance, UAT, release, production, or GA readiness.
`HDNS-B0018` and `HDNS-S005` remain In Progress.
