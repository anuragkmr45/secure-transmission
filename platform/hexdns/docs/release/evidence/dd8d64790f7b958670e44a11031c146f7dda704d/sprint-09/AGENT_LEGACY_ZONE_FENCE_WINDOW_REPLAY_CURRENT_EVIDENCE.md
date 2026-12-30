# Agent Legacy Zone-Fence Window Replay Guard

- Source commit: `b4c6b865ed060b5047daa3c36bb342382ec81fd6`
- Related tasks: `HDNS-B0013`, `HDNS-S005`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Change

The Agent delivery inbox now binds duplicate replays of legacy per-zone
high-water rows, which do not retain `notBefore` and `expiresAt`, to the
original retained delivery receipt time. If a duplicate replay supplies a
zone-fence window that no longer covers the retained `receivedAt` timestamp,
the replay fails with `ErrDeliveryStaleZoneFence` before state mutation.

This preserves compatibility for older retained high-water rows while
preventing a replay from changing the effective acceptance window around the
same retained zone generation, desired hash, epoch and fencing token.

## Verification

- Expected-red focused Dockerized regression failed before implementation:
  a duplicate replay against a legacy high-water row accepted a shifted
  `notBefore`/`expiresAt` window that excluded the original retained
  `receivedAt` timestamp.
- Focused Dockerized regression passed after implementation:
  `go test ./internal/state -run '^(TestDeliveryInboxLegacyZoneFenceHighWaterRequiresReplayWindowCoverOriginalReceipt|TestDeliveryInboxPersistsPerZoneFenceHighWaterAndRejectsReplay)$' -count=1 -v`.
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
