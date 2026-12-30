---
title: Agent Pending Apply Retained Fence Binding Current Evidence
status: current
scope: HDNS-B0013, HDNS-S005
source_commit: 4c76befa0688bc1c170a2b742802bd92dda12101
evidence_date: 2026-07-29
---

# Agent Pending Apply Retained Fence Binding Current Evidence

Source commit `4c76befa0688bc1c170a2b742802bd92dda12101` makes retained
pending apply-result replay bind retained `result.zoneWriter` evidence to the
Agent's local delivery fence high-water when matching fence evidence is still
retained for that delivery.

The Agent now rejects replayed writer evidence before contacting Manager when a
successful fenced retained delivery omits `zoneWriter` evidence, when a fenced
delivery is reported as writer-skipped, when a writer result claims a zone ID
outside the retained delivery fences, when a writer zone name or desired/observed
hash contradicts the retained delivery fence, or when a successful writer report
omits a retained fenced zone.

## Verification

- Focused Dockerized Agent regression passed:
  `TestDeliverPendingApplyResultRejectsRetainedWriterEvidenceOutsideDeliveryFenceWithoutManagerReplay`.
- Expected-red focused Dockerized Agent regression failed before the missing
  evidence guard because successful fenced retained deliveries without
  `zoneWriter` evidence reached `POST /api/v1/agent/config-apply-result`
  instead of failing locally.
- Adjacent Dockerized Agent replay/status subset passed:
  `TestDeliverPendingApplyResultRejectsRetainedWriterEvidenceOutsideDeliveryFenceWithoutManagerReplay`,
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
