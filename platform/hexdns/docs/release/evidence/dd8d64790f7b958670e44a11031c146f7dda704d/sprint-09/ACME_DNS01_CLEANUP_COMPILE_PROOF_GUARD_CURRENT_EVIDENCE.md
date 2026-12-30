---
title: ACME DNS-01 cleanup compile proof fragment guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Cleanup Compile Proof Fragment Guard Evidence

Source commit: `b17cbe6d4859bd66b3d1834913ae3ff69d89ec29`

## Summary

Manager ACME DNS-01 cleanup desired-state compilation now rejects retained
future cleanup proof fragments. A row still labeled `cleanup_requested` must
retain present-observation proof and cleanup-request proof, while having no
cleanup generation, cleanup delivery timestamp, cleaned timestamp, or failure
markers before it can be listed as a protected value or compiled into cleanup
Agent desired state.

The seed and PostgreSQL stores apply the same clean cleanup-requested predicate,
and PostgreSQL also guards the final `cleanup_requested` to `cleanup_desired`
update against a race that adds cleanup or failure fragments between read and
write.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/store/acme_dns01_intent.go` | `edeb7b1e205b22b5d5a45800fba31d002a6cb0aa0b0ac7a6ab4395cf599d8131` |
| `services/manager-api/internal/store/acme_dns01_intent_postgres.go` | `e75f3c709ba1fa005c88a7e717986816339c65768efd34e905c76522b20eea08` |
| `services/manager-api/internal/store/acme_dns01_intent_test.go` | `85bbb34d2c5190d9ca89e83f3c3b5958d34a2c15552a7b58ebbfe7df0a8094c9` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentCleanupCompileRejectsFutureCleanupProof -count=1` failed because a `cleanup_requested` row with retained `cleanup_generation` was compiled into cleanup desired state.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentCleanupCompileRejectsFutureCleanupProof -count=1`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01Status|TestACMEDNS01.*Proof|TestACMEDNS01ChallengeIntent.*Requested|TestACMEDNS01ChallengeIntent.*Desired|TestACMEDNS01ChallengeIntentLifecycleRequiresRetainedAgentPublicationProof|TestACMEDNS01ChallengeIntentCompileDesiredState|TestACMEDNS01ChallengeIntentCleanupCompile' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate checker failed stale for the changed ACME
DNS-01 store material before the manifest repin, then passed after
`hexdns_commit_sha` was updated to
`b17cbe6d4859bd66b3d1834913ae3ff69d89ec29`.

## Cleanup

Post-test cleanup audit found no project-scoped `lab_` or `hexdns` containers,
volumes, or images before the source commit and after the source commit.

## Remaining Gates

This is bounded Manager store source-test and candidate-pin evidence only. It
does not prove production DNS/VIP/independent observation, clean-target
`HDNS-T0398`, external acceptance, UAT, release, production, or GA readiness.
`HDNS-B0018` and `HDNS-S005` remain In Progress.
