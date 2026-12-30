---
title: Agent Pending Apply Retained Delivery Binding Current Evidence
status: current
scope: HDNS-B0013, HDNS-S005
source_commit: 15f00495fed56144b22b3438c84238e34ef7fd21
evidence_date: 2026-07-29
---

# Agent Pending Apply Retained Delivery Binding Current Evidence

Source commit `15f00495fed56144b22b3438c84238e34ef7fd21` binds retained
pending apply-result replay to the Agent's local delivery inbox before any
Manager replay attempt.

Pending apply-result replay now requires a matching unacknowledged retained
delivery, matching retained config version, terminal retained inbox status, and
exact retained result JSON. Unknown delivery IDs, changed config versions,
tampered result JSON and already acknowledged retained deliveries fail locally
without contacting Manager.

## Verification

- Expected-red focused Dockerized Agent regression failed before implementation
  because unbound retained delivery states reached
  `POST /api/v1/agent/config-apply-result` instead of failing locally.
- Focused Dockerized Agent regression passed after implementation:
  `TestDeliverPendingApplyResultRejectsUnboundRetainedDeliveryWithoutManagerReplay`.
- Adjacent Dockerized Agent replay/status subset passed:
  `TestDeliverPendingApplyResultRejectsAmbiguousRetainedJSONWithoutManagerReplay`,
  `TestDeliverPendingApplyResultRejectsUnboundRetainedDeliveryWithoutManagerReplay`,
  `TestPollOnceRecoversCompletedDiskApplyAfterRestartWithoutReapply`, and
  `TestPollOnceDoesNotRepeatDryRunOrLeavePendingApply`.
- `make test-agent` passed.
- Standard source gates passed: `make fmt-check`, `make secret-scan`,
  `git diff --check`, `make tracker-check`, active-index validation, and
  `make contract-check-strict`.
- `make contract-check-strict` included the HexShield candidate checker and
  passed without an integration-candidate repin.

## Hashes

- `services/agent/cmd/hexdns-agent/main.go` SHA-256:
  `be3adb0963fa79ce370d9936b1eb979e4836ac0a8c2e28ff75817522b04e4017`
- `services/agent/cmd/hexdns-agent/main_test.go` SHA-256:
  `96523697229090b7db9cfebf574a5dd364c825cf238fbf714b950d18151ed6e0`

## Cleanup

Pre-source-commit and post-source-commit cleanup audits found no generated
cache files and no project-scoped HexDNS Docker containers, volumes, or
networks.

## Remaining Gates

This is bounded HDNS-B0013/S005 Agent source-test anti-replay hardening only.
Live production Agent mTLS reconnect, external signing-key custody or rotation,
CA rollover, revocation distribution, rollback-resistant multi-replica state,
production service-manager behavior, clean-target HDNS-T0398, external
acceptance, independent UAT, release, and GA remain open. `HDNS-B0013` and
`HDNS-S005` remain In Progress.
