# Agent Delivery Zone-Fence Window Replay Guard

- Source commit: `a521613c3ce8817bc4fcfc58986c665fd275e200`
- Related tasks: `HDNS-B0013`, `HDNS-S005`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Change

The Agent delivery inbox now persists each accepted zone delivery fence's
`notBefore` and `expiresAt` values into the per-zone high-water record. Exact
duplicate delivery replay acceptance compares those retained window bounds along
with the retained fence identity, generation, hash, epochs and fencing token.

This prevents a retained duplicate delivery replay from extending or shifting
the original fence validity window while keeping the same fence token and zone
content. Legacy high-water rows that predate these fields remain loadable, but
newly accepted fenced deliveries retain and enforce their original window.

## Verification

- Expected-red focused Dockerized regression failed before implementation:
  a duplicate replay of `delivery-zone-v1` with the same fence token/content but
  shifted `notBefore`/`expiresAt` returned success.
- Focused Dockerized regression passed after implementation:
  `go test ./internal/state -run '^TestDeliveryInboxPersistsPerZoneFenceHighWaterAndRejectsReplay$' -count=1 -v`.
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
