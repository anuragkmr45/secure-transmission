# Agent Zone-Fence Retained Receipt Window Guard

- Source commit: `5b6acb03249a4d636769dbf4e2c4068a57500821`
- Related tasks: `HDNS-B0013`, `HDNS-S005`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Change

The Agent delivery inbox now requires every duplicate zone-fence replay window
to cover the original retained delivery `receivedAt` timestamp, regardless of
whether the retained high-water row already has persisted `notBefore` and
`expiresAt` fields or is a legacy row without them.

This makes duplicate replay fail closed when retained local state is
contradictory: a high-water row may match the replay's token, generation, hash,
epochs and window exactly, but it is still rejected if that retained window
does not cover the original delivery receipt.

## Verification

- Expected-red focused Dockerized regression failed before implementation:
  a duplicate replay against a current high-water row with exact window fields
  returned success even though the retained original `receivedAt` timestamp was
  outside that window.
- Focused Dockerized regression passed after implementation:
  `go test ./internal/state -run '^(TestDeliveryInboxCurrentZoneFenceHighWaterRequiresRetainedWindowCoverOriginalReceipt|TestDeliveryInboxLegacyZoneFenceHighWaterRequiresReplayWindowCoverOriginalReceipt|TestDeliveryInboxPersistsPerZoneFenceHighWaterAndRejectsReplay)$' -count=1 -v`.
- Adjacent Dockerized Agent state package passed:
  `go test ./internal/state -count=1`.
- Full Dockerized Agent suite passed:
  `make test-agent`.
- Standard source gates passed before evidence sync:
  `make fmt-check`, `make tracker-check`, `make secret-scan`,
  `git diff --check`, active-index validation, and
  `make contract-check-strict`.
- `make docs-check` failed before evidence sync only because reviewed material
  hashes for `services/agent/internal/state/inbox.go` and
  `services/agent/internal/state/state_test.go` changed.

## Limits

This is bounded Agent source-test evidence only. It does not prove production
Agent mTLS reconnect, external signing-key custody or rotation, CA rollover,
rollback-resistant multi-replica Agent state, production PowerDNS/VIP or
independent observer behavior, clean-target `HDNS-T0398`, external acceptance,
UAT, release, production acceptance, or GA readiness.
