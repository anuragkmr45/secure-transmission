# Agent Zone-Fence High-Water Strict Time Advance Guard

- Source commit: `519ffc7eb25d4194d8b4678b9720f3d9b6bf703c`
- Related tasks: `HDNS-B0013`, `HDNS-S005`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Change

The Agent delivery inbox now requires an advancing per-zone fenced delivery to
carry a receipt timestamp strictly later than the retained high-water timestamp
for that zone. Same-instant high-water advancement is rejected along with
backward timestamp movement.

This removes ambiguous ordering for retained per-zone high-water proof.

## Verification

- Expected-red focused Dockerized regression failed before implementation:
  an advancing fenced delivery with a receipt timestamp equal to the retained
  zone high-water timestamp was accepted and retained with no timestamp
  progress.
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
