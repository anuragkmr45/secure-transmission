# ACME DNS-01 UpdatedAt Proof Boundary Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0018, HDNS-S005

Source commit: 570a1a3ed1a3bbcbc74c29de275b682843022652

Reviewed source file hashes:

- `services/manager-api/internal/store/acme_dns01_intent.go`: `8378a80a385d56ee039f0fb19febf71468ef4cfa527fa1799f0f2935a3282291`
- `services/manager-api/internal/store/acme_dns01_intent_test.go`: `190918a5507db67e953b976817542a98a4586adfa6bfafcc876e14fe766ddbb9`
- `services/manager-api/internal/api/acme_dns01.go`: `0b3b56203f042f1a1015ca069906d3f9f17e2d1a14029c649bc586ac6a1fe114`
- `services/manager-api/internal/api/acme_dns01_test.go`: `be89670bd1e9e3e74c3d45882e823c33f9e1d8d88ac8411d4ad53c4b6fdb2a48`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `64f5814e4f544631ba0a0e1dedc2955ed00e198584a0d34eb5116ac830651c84`

## Summary

ACME DNS-01 retained Agent publication, observation, cleanup-delivery, and cleanup-absence proof chains now require each claimed transition timestamp to be covered by the row's `updatedAt`. A retained row can no longer claim that Agent acknowledgement, observation pending, authoritative observation, cleanup requested, cleanup delivered, or cleaned proof happened after the last recorded row update.

The store keeps the active pending-state expiry-deadline guard for Agent-acknowledged and observation-pending transitions, while observed and cleanup proof chains remain independent of an active present-expiry window after observation. The API status projection uses the same `updatedAt` boundary so corrupt retained rows project as ambiguous and suppress proof markers.

The HexShield integration candidate is repinned to source commit `570a1a3ed1a3bbcbc74c29de275b682843022652` because `services/manager-api/internal/store/acme_dns01_intent.go` and `services/manager-api/internal/api/acme_dns01.go` are reviewed candidate material.

This is bounded Manager store/API source-test and candidate-pin hardening only. Production DNS/VIP behavior, production independent observer evidence, production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.

## Expected-Red Proof

Command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentMarkObservedRequiresUpdatedAtAfterPublicationProof -count=1 -v
```

Result before implementation:

- The test failed because a retained observation-pending intent with `observationPendingAt` later than `updatedAt` advanced to `observed` and wrote observation proof.

## Verification

Commands passed after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntentMarkObservedRequires(UpdatedAtAfterPublicationProof|AgentPublicationTimestampOrder|AgentAcknowledgementAfterRequest|CleanProof)|TestACMEDNS01ChallengeIntentMarkCleanupRequestedRequiresPresentObservationTimestampOrder|TestACMEDNS01ChallengeIntentMarkCleanedRequiresCleanupTimestampOrder' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(MarkObservedRequires(UpdatedAtAfterPublicationProof|AgentPublicationTimestampOrder|AgentAcknowledgementAfterRequest|CleanProof)|MarkCleanupRequestedRequiresPresentObservationTimestampOrder|MarkCleanedRequiresCleanupTimestampOrder|LifecycleRequiresRetainedAgentPublicationProof|RequestedProofRequiresLifecycleOrderForCompileAndDesired|RequestedProofRequiresRequestTimeForCompileAndDesired|CreateReplayRejectsExpiredPendingProof|MarkObservedIgnoresExpiredPendingIntent|MarkExpiredRequiresCleanPendingProof)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(PresentReplayPendingRejectsCorruptAgentAcknowledgementProof|StatusSeparatesPresentObservationFromCleanupAbsenceProof)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(StatusSeparatesPresentObservationFromCleanupAbsenceProof|DoesNotExpireMalformedRetainedLifecycleTimestamp|DoesNotExpireMalformedRetainedPresentRequestedAt|PresentReplayPendingRejectsCorruptAgentAcknowledgementProof|PresentExpiresStaleDurableIntentBeforeSameValueCreate|PresentRejectsSameKeyExpiredIntentReplayAsPending|StatusRecordsExpiredPendingIntentBeforeProjection|CheckRecordsExpiredIntentAfterPropagationFailure)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(CleanupRecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -count=1
make test-manager
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
make docs-check
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
```

All listed standard evidence-synchronization gates passed after the candidate repin.

Post-commit cleanup audit found no matching transient repo artifacts and no project-scoped HexDNS/HexShield/lab ACME containers, volumes, networks, or images to remove.
