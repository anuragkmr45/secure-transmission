# Agent Zone-Fence High-Water Receipt Binding Guard

- Source commit: `387293b8ffcf5d498222f2308e350be80c4c702a`
- Related tasks: `HDNS-B0013`, `HDNS-S005`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Change

The Agent delivery inbox now validates retained per-zone high-water rows
against retained delivery receipts when the referenced delivery is still in the
local inbox. A high-water row that points at a retained delivery must carry an
`updatedAt` timestamp equal to that delivery's original `receivedAt` timestamp.

This rejects contradictory local state before later fenced delivery processing
can trust or advance the retained high-water row.

## Verification

- Expected-red focused Dockerized regression failed before implementation:
  a retained high-water row pointed at a retained delivery but carried a
  different `updatedAt` timestamp, and later fenced delivery advancement was
  accepted.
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
