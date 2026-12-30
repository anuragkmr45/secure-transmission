---
title: ACME DNS-01 status owner proof guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Status Owner Proof Guard Evidence

Source commit: `9a28d27b067b0cd5d2ffe1fe67b643d590d3f40a`

## Summary

Manager ACME DNS-01 status projection now validates the retained intent owner
before reporting normal lifecycle progress. The retained owner must match the
canonical ACME automation owner `securecomm_acme_dns01_writer`.

If the retained owner is malformed or belongs to another writer, the status
response projects `intentStatus=ambiguous`, `providerStatus=ambiguous`,
`agentStatus=ambiguous` and `propagationState=ambiguous` through the existing
proof-masking path. Status polling also skips pending-intent expiry mutation
when retained challenge identity, value fingerprint or owner proof is corrupt,
so a damaged row returns a truthful ambiguous status instead of being converted
to an expired ACME-owned intent.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/acme_dns01.go` | `e0f3aa042fd3322403a04c8a9d9585be3e15a271c404859c6810f0523e829175` |
| `services/manager-api/internal/api/acme_dns01_test.go` | `84c9a32cb7355f9093a6645f451795b3d723eb20bf668e72fb054457cbb60b82` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `99f604bddfb9f80808e45a2da14d3a08594fd41731aafb1c4161d5a2b5a0034a` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01Status(DoesNotExpireMalformedRetainedOwner|SeparatesPresentObservationFromCleanupAbsenceProof)' -count=1` failed because an expired requested intent with `Owner=manual_operator` was converted to `expired`, and a retained requested intent with the same malformed owner projected normal `intent_recorded` progress.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01Status(DoesNotExpireMalformedRetainedOwner|SeparatesPresentObservationFromCleanupAbsenceProof)' -count=1`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01(Status|Present(ReplaysRetainedPendingIntentStatuses|RejectsSameKeyRequestedReplayWithFutureProof|RejectsSameKeyExpiredIntentReplayAsPending)|Cleanup(RecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|RejectsCleanupRequestedReplayWithFutureProof)|CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured)|TestACMEDNS01.*Proof|TestACMEDNS01ChallengeIntentLifecycleRequiresRetainedAgentPublicationProof|TestACMEDNS01ChallengeIntentMarkObservedRecordsOnlyPendingMatchingProof|TestACMEDNS01ChallengeIntentMarkCleanupRequestedRequiresObservedProof|TestACMEDNS01ChallengeIntentCleanupCompile' -count=1`
- `make test-manager`
- `make fmt-check`
- `python3 scripts/quality/validate_tracker.py`
- `make docs-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/update_active_execution_index.py --validate-only`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate manifest has been repinned to source commit
`9a28d27b067b0cd5d2ffe1fe67b643d590d3f40a`; the candidate checker passed after
the repin.

## Cleanup

Post-test cleanup audit found no project-scoped `lab_` or `hexdns` containers,
volumes, networks, images, `.hexdns-lab`, `.hexdns-airgap-work`, or Python cache
artifacts before the evidence commit.

## Remaining Gates

This is bounded Manager API source-test and candidate-pin evidence only. It
does not prove production DNS/VIP behavior, production independent observer
evidence, production PostgreSQL/PowerDNS deployment, clean-target `HDNS-T0398`,
external HexShield/SecureCommKit acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
