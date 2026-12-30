# Agent Delivery Inbox Timestamp Order Current Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0013, HDNS-S005

Source commit: `41a1662d80c6c2e6764c76d9a18932877c66f779`

Reviewed source hashes:

- `services/agent/internal/state/inbox.go`
  SHA-256 `dd07d033f7a6e8176e6d074d7db0fcd99b0129551a29e4719aca7a5b75ae8a75`
- `services/agent/internal/state/state_test.go`
  SHA-256 `3d4c229102bd9e160a6bf7eaa2d451e754ca3607c3048decb314d7bdcba3497c`

## Summary

Agent desired-state delivery inbox evidence now preserves monotonic timestamp
order. Retained delivery `updatedAt` must not precede `receivedAt`, and retained
`acknowledgedAt` must not precede the terminal update timestamp. The live
transition helpers reject backward applying, result, and acknowledgement
timestamps before mutating retained delivery state.

This hardens the local Agent anti-replay proof chain used after restart or
replacement. It prevents retained inbox evidence from making a later transition
appear to have happened before the delivery was received or before the terminal
result was recorded.

## Expected-Red Proof

Before implementation, the focused Dockerized Agent state regression failed
because `MarkDeliveryApplying` accepted an applying timestamp earlier than the
retained receipt:

```text
state_test.go:937: backward applying timestamp error = <nil>, want ErrDeliveryTransition
```

## Verification

The following commands passed after the source change:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/state -run TestDeliveryInboxFailsClosedOnCorruptionOrCapacity -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/state -run 'TestDeliveryInbox(FailsClosedOnCorruptionOrCapacity|PersistsHighWaterAndRejectsStaleGeneration|PersistsPerZoneFenceHighWaterAndRejectsReplay|RejectsMalformedOrCorruptPerZoneFenceState)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/state -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run 'TestPollOnce(RejectsDeliveryIdentityContentChangeWithoutReapply|RejectsOlderGenerationBeforeDiskMutation|DoesNotReapplyExactTerminalHistoricalGeneration|ResumesRetainedReceivedDeliveryAfterRestart)' -count=1 -v
make test-agent
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
```

## Cleanup

Generated `__pycache__` directories were removed. The Docker cleanup audit found
no project-scoped HexDNS, HexShield or lab containers or volumes. Only shared or
default Docker networks were present.

## Remaining Gates

HDNS-B0013 remains In Progress. Still open: live production Agent mTLS reconnect
evidence, external signing-key custody and rotation ceremony, CA rollover,
production service-manager and live rollback drill behavior, rollback-resistant
multi-replica state, clean-target HDNS-T0398, independent UAT, release and GA.

HDNS-S005 remains In Progress for external HexShield acceptance, clean-target
evidence, UAT, release and GA.
