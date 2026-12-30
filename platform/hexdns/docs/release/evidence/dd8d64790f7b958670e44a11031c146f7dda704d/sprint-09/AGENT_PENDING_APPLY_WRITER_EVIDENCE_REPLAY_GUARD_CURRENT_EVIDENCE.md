---
title: Agent Pending Apply Writer Evidence Replay Guard Current Evidence
status: current
scope: HDNS-B0013, HDNS-S005
source_commit: a1203355f2d3bc22b7cf7b82aa8a440492f187f7
evidence_date: 2026-07-29
---

# Agent Pending Apply Writer Evidence Replay Guard Current Evidence

Source commit `a1203355f2d3bc22b7cf7b82aa8a440492f187f7` makes retained
pending apply-result replay validate `result.zoneWriter` evidence locally
before any Manager replay attempt.

Corrupted retained writer evidence now fails during local decode when it has
unsupported report fields, missing or invalid status, invalid result arrays,
duplicate zone identities, non-canonical zone names, non-lowercase or mismatched
SHA-256 state hashes, non-boolean applied/idempotent fields, missing or non-exact
SOA serial evidence, inconsistent partial/error fields, or failed writer
evidence attached to a successful apply result.

## Verification

- Expected-red focused Dockerized Agent regression failed before implementation
  because malformed retained `zoneWriter` evidence reached
  `POST /api/v1/agent/config-apply-result` instead of failing locally.
- Focused Dockerized Agent regression passed after implementation:
  `TestDeliverPendingApplyResultRejectsAmbiguousRetainedJSONWithoutManagerReplay`.
- Adjacent Dockerized Agent replay/status subset passed:
  `TestDeliverPendingApplyResultRejectsAmbiguousRetainedJSONWithoutManagerReplay`,
  `TestDeliverPendingApplyResultRejectsUnboundRetainedDeliveryWithoutManagerReplay`,
  `TestPollOnceRecoversCompletedDiskApplyAfterRestartWithoutReapply`, and
  `TestPollOnceDoesNotRepeatDryRunOrLeavePendingApply`.
- `make test-agent` passed.
- Source gates passed before evidence sync: `make fmt-check`,
  `make secret-scan`, `git diff --check`, `make tracker-check`,
  active-index validation, and `make contract-check-strict`.
- `make docs-check` initially failed only on reviewed material hash drift for
  `services/agent/cmd/hexdns-agent/main.go` and
  `services/agent/cmd/hexdns-agent/main_test.go`; those hashes are refreshed by
  this evidence sync.

## Hashes

- `services/agent/cmd/hexdns-agent/main.go` SHA-256:
  `be3adb0963fa79ce370d9936b1eb979e4836ac0a8c2e28ff75817522b04e4017`
- `services/agent/cmd/hexdns-agent/main_test.go` SHA-256:
  `96523697229090b7db9cfebf574a5dd364c825cf238fbf714b950d18151ed6e0`

## Cleanup

Post-source-commit cleanup audits found no generated cache files and no
project-scoped HexDNS Docker containers, volumes, or networks.

## Remaining Gates

This is bounded HDNS-B0013/S005 Agent source-test anti-replay hardening only.
Live production Agent mTLS reconnect, external signing-key custody or rotation,
CA rollover, revocation distribution, rollback-resistant multi-replica state,
production service-manager behavior, clean-target HDNS-T0398, external
acceptance, independent UAT, release, and GA remain open. `HDNS-B0013` and
`HDNS-S005` remain In Progress.
