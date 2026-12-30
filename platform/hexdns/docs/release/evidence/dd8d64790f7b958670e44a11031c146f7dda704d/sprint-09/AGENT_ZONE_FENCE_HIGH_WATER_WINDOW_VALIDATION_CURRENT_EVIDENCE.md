# Agent Zone-Fence High-Water Window Validation Guard

- Source commit: `bd8d03cc576b1b93c4116a7924685aee1b7ba816`
- Related tasks: `HDNS-B0013`, `HDNS-S005`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Change

The Agent delivery inbox now validates retained per-zone high-water window
state more strictly. When a high-water row retains `notBefore` and `expiresAt`,
that window must cover the retained high-water `updatedAt` timestamp. Legacy
rows without retained window fields remain loadable.

This fails closed on contradictory retained local state before later fenced
delivery processing can trust or advance that high-water row.

## Verification

- Expected-red focused Dockerized regression failed before implementation:
  a retained high-water row with a syntactically valid persisted window that did
  not cover its own `updatedAt` timestamp was accepted, and a later fenced
  delivery advanced state.
- Focused Dockerized regression passed after implementation:
  `go test ./internal/state -run '^(TestDeliveryInboxRejectsMalformedOrCorruptPerZoneFenceState|TestDeliveryInboxCurrentZoneFenceHighWaterRequiresRetainedWindowCoverOriginalReceipt|TestDeliveryInboxLegacyZoneFenceHighWaterRequiresReplayWindowCoverOriginalReceipt|TestDeliveryInboxPersistsPerZoneFenceHighWaterAndRejectsReplay)$' -count=1 -v`.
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
