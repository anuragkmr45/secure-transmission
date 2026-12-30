---
title: ACME DNS-01 status TTL proof guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Status TTL Proof Guard Evidence

Source commit: `0c9df10e44a99e9d549051b3df925b8098c3f1c4`

## Summary

Manager ACME DNS-01 status projection now treats an out-of-range retained
intent TTL as contradictory durable proof. The public status response switches
to `intentStatus=ambiguous`, masks proof markers through the existing ambiguous
projection path, and emits the bounded default DNS-01 TTL instead of echoing the
corrupt retained TTL outside the documented 30-300 second range.

This prevents a damaged retained intent row from being reported as ordinary
pending Agent publication progress with an impossible DNS-01 TTL.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/acme_dns01.go` | `e0f3aa042fd3322403a04c8a9d9585be3e15a271c404859c6810f0523e829175` |
| `services/manager-api/internal/api/acme_dns01_test.go` | `84c9a32cb7355f9093a6645f451795b3d723eb20bf668e72fb054457cbb60b82` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `0b600ad97ee8ead6461ddb7a67bcd3c96e2caa444b5fdedc5e776c155c10afac` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof -count=1` failed because a retained `requested` intent with TTL `301` returned `intent_recorded` status and exposed `TTL:301`.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof -count=1`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01(Status|Present(ReplaysRetainedPendingIntentStatuses|RejectsSameKeyRequestedReplayWithFutureProof|RejectsSameKeyExpiredIntentReplayAsPending)|Cleanup(RecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|RejectsCleanupRequestedReplayWithFutureProof)|CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured)|TestACMEDNS01.*Proof|TestACMEDNS01ChallengeIntentLifecycleRequiresRetainedAgentPublicationProof|TestACMEDNS01ChallengeIntentMarkObservedRecordsOnlyPendingMatchingProof|TestACMEDNS01ChallengeIntentMarkCleanupRequestedRequiresObservedProof|TestACMEDNS01ChallengeIntentCleanupCompile' -count=1`
- `make test-manager`
- `make fmt-check`
- `python3 scripts/quality/validate_tracker.py`
- `make docs-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/update_active_execution_index.py --validate-only`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate checker failed stale for
`services/manager-api/internal/api/acme_dns01.go` before the manifest repin, then
passed after `hexdns_commit_sha` was updated to
`0c9df10e44a99e9d549051b3df925b8098c3f1c4`.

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
