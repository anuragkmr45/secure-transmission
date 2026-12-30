# Agent Zone-Fence High-Water Timestamp Monotonic Guard

- Source commit: `577589190acb121c19f52db9367bbda5b3477c10`
- Related tasks: `HDNS-B0013`, `HDNS-S005`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Change

The Agent delivery inbox now rejects advancing per-zone fenced deliveries whose
receipt timestamp is earlier than the retained high-water timestamp for that
zone. This prevents a later generation/fencing-token advance from moving the
zone high-water `updatedAt` proof backward.

## Verification

- Expected-red focused Dockerized regression failed before implementation:
  an advancing fenced delivery with a receipt timestamp earlier than the
  retained zone high-water timestamp was accepted and rewound the retained
  high-water time.
- Focused Dockerized regression passed after implementation:
  `go test ./internal/state -run '^(TestDeliveryInboxPersistsPerZoneFenceHighWaterAndRejectsReplay|TestDeliveryInboxRejectsMalformedOrCorruptPerZoneFenceState|TestDeliveryInboxRejectsPerZoneFenceOutsideReceiptWindow)$' -count=1 -v`.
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
