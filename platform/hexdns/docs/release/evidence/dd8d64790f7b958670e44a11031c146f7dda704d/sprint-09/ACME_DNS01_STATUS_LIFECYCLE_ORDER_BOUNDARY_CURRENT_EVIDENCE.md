# ACME DNS-01 Status Lifecycle Order Boundary Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0018, HDNS-S005

Source commit: 0b125a7a62c1a474c4625da3bc1bf651bcc644ba

Reviewed source file hashes:

- `services/manager-api/internal/api/acme_dns01.go`: `992560d046839ce06574aa3510c7125d8c1fd28070134ca893c363832db492e8`
- `services/manager-api/internal/api/acme_dns01_test.go`: `d168fb3238c44bbe915178b7c83137e40837aa0b52ea13b8fae245661b439414`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `0480ad73e1881c20dde474c3a29f83fef91863df17e4e84cb28350c414c6ac6d`

## Summary

ACME DNS-01 public status projection now validates the retained lifecycle timestamp order before reporting normal requested-state progress. The retained proof must have canonical `createdAt`, `presentRequestedAt`, and `updatedAt` values, and the order must be `createdAt <= presentRequestedAt <= updatedAt`.

A retained requested row with `createdAt` later than `presentRequestedAt`, or `presentRequestedAt` later than `updatedAt`, now projects as ambiguous instead of `intent_recorded` or `pending_agent_delivery`. This keeps public status aligned with the store proof boundary that already rejects impossible lifecycle ordering before desired-state compilation or desired transition.

The HexShield integration candidate is repinned to source commit `0b125a7a62c1a474c4625da3bc1bf651bcc644ba` because `services/manager-api/internal/api/acme_dns01.go` is reviewed candidate material.

This is bounded Manager API status-truth and candidate-pin hardening only. Production DNS/VIP behavior, production independent observer evidence, production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.

## Expected-Red Proof

Command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof -count=1 -v
```

Result before implementation:

- The new requested-row fixture failed because a retained row with `createdAt` after `presentRequestedAt` projected `intentStatus=requested`, `providerStatus=intent_recorded`, `agentStatus=pending_agent_delivery`, `propagationState=awaiting_agent_publication`, and `retryable=true`.

## Verification

Commands passed after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/api/acme_dns01.go services/manager-api/internal/api/acme_dns01_test.go
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(StatusSeparatesPresentObservationFromCleanupAbsenceProof|DoesNotExpireMalformedRetainedLifecycleTimestamp|DoesNotExpireMalformedRetainedPresentRequestedAt|PresentReplayPendingRejectsCorruptAgentAcknowledgementProof|StatusRecordsExpiredPendingIntentBeforeProjection)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(RequestedProofRequiresLifecycleOrderForCompileAndDesired|MarkObservedRequiresUpdatedAtAfterPublicationProof|LifecycleRequiresRetainedAgentPublicationProof)' -count=1 -v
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

All listed standard evidence-synchronization gates passed after tracker, state, evidence, and candidate synchronization.

Cleanup audit found no matching transient repo artifacts and no project-scoped HexDNS/HexShield/lab ACME containers, volumes, networks, or images to remove.
