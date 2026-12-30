# Agent Delivery Duplicate Zone-Fence Replay Guard

- Source commit: `bc1b0c78b8f22dc1d5966fdab88b2d8721753c09`
- Related tasks: `HDNS-B0013`, `HDNS-S005`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Change

The Agent delivery inbox now binds exact duplicate delivery replay acceptance to the
retained per-zone delivery-fence high-water for that same delivery ID. A replay
that omits retained fences, changes retained fence identity/content, or adds
unretained fences is rejected before state mutation with
`ErrDeliveryStaleZoneFence`.

This closes a bounded anti-replay gap where an otherwise exact retained delivery
could bypass fence-envelope comparison through the duplicate fast path.

## Verification

- Expected-red focused Dockerized regression failed before implementation:
  `ReceiveDeliveryWithZoneFences` accepted a duplicate replay of
  `delivery-zone-v1` with no zone fences and returned no error.
- Focused Dockerized regression passed after implementation:
  `go test ./internal/state -run '^TestDeliveryInboxPersistsPerZoneFenceHighWaterAndRejectsReplay$' -count=1 -v`.
- Adjacent Dockerized Agent state package passed:
  `go test ./internal/state -count=1`.
- Full Dockerized Agent suite passed:
  `make test-agent`.
- Standard gates passed before evidence sync:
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
