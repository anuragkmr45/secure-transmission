# ACME DNS-01 Intent Lifecycle Proof Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0018, HDNS-S005

Source commit: 49955b635c9f755a42640b63b0b0b21912203d2b

Reviewed source file hashes:

- `services/manager-api/internal/store/acme_dns01_intent.go`: `2278cf3af47341ba7469aa7c6c1579a2e8ae38594a1c2c3bbc34a232a367183b`
- `services/manager-api/internal/store/acme_dns01_intent_test.go`: `9c3cc74f382c239dd4e5a5773d4235c27ec9019cac091f80929f0a9d0fe4803e`
- `services/manager-api/internal/api/acme_dns01_test.go`: `fac138aec5e8354936c95b8fea072c618a0ee33ddc4a279eae1cce563cb52482`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `e69336fd6c86f0b798b4f3d7a33a9647cab5e141323ef59251a8fc43ee1de922`

## Summary

ACME DNS-01 retained intent proof now requires coherent lifecycle ordering across `createdAt`, `presentRequestedAt`, `updatedAt`, and `expiresAt`. Corrupt requested rows where creation appears after the present request are no longer listed for desired-state compilation and cannot advance to desired state or write audit evidence.

Synthetic expiry API fixtures were updated to preserve lifecycle order when they intentionally backdate `presentRequestedAt`, keeping legitimate expiry behavior covered separately from corrupt proof rejection.

The HexShield integration candidate was repinned to source commit `49955b635c9f755a42640b63b0b0b21912203d2b` because `services/manager-api/internal/store/acme_dns01_intent.go` is reviewed candidate material.

This is bounded Manager store/API source-test and candidate-pin hardening only. Production DNS/VIP behavior, production independent observer evidence, production PostgreSQL/PowerDNS proof, clean-target T0398, external acceptance, UAT, release, and GA remain open.

## Expected-Red Proof

Command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentRequestedProofRequiresLifecycleOrderForCompileAndDesired -count=1 -v
```

Result before implementation:

- The test failed because a retained requested intent with `createdAt` after `presentRequestedAt` was still returned by `ListRequestedACMEDNS01ChallengeIntentProtectedValues`.

## Verification

Commands passed after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(RequestedProofRequiresLifecycleOrderForCompileAndDesired|RequestedProofRequiresRequestTimeForCompileAndDesired|CreateReplayRejectsExpiredPendingProof|MarkObservedRequiresAgentPublicationTimestampOrder|MarkObservedRequiresAgentAcknowledgementAfterRequest|MarkObservedIgnoresExpiredPendingIntent|MarkExpiredRequiresCleanPendingProof)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(PresentExpiresStaleDurableIntentBeforeSameValueCreate|PresentRejectsSameKeyExpiredIntentReplayAsPending|StatusRecordsExpiredPendingIntentBeforeProjection|CheckRecordsExpiredIntentAfterPropagationFailure)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -count=1
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'ACMEDNS01|DNS01|FrontendContractArtifacts|NodeDesiredState' -count=1
make test-manager
make fmt-check
make secret-scan
git diff --check
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
```

The first strict contract run before repinning failed stale for `services/manager-api/internal/store/acme_dns01_intent.go`; the rerun passed after candidate repin.

Post-source-commit cleanup scans found no matching transient files or project Docker containers, volumes, networks, or images to remove.
