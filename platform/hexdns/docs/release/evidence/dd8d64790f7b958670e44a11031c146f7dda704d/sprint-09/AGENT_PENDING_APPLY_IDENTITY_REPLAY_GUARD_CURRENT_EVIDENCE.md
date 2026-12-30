---
title: Agent Pending Apply Identity Replay Guard Current Evidence
status: current
scope: HDNS-B0013, HDNS-S005
source_commit: f5ff75c89f6f3fdb1f0ea3b8734afb4c4b19a70e
evidence_date: 2026-07-29
---

# Agent Pending Apply Identity Replay Guard Current Evidence

Source commit `f5ff75c89f6f3fdb1f0ea3b8734afb4c4b19a70e` makes the
Agent reject corrupted locally retained pending apply-result identity metadata
before replaying it to Manager.

Retained pending apply results now validate delivery IDs, delivery-claim
tokens and config versions with the same exactness shape used by Manager apply
result admission. Padded, control-bearing or path-like retained identities fail
at local decode time and cannot become a Manager replay attempt.

The later retained delivery binding guard at source commit
`15f00495fed56144b22b3438c84238e34ef7fd21` preserves this identity boundary
and binds retained apply-result replay back to the Agent delivery inbox before
Manager replay.

## Verification

- Expected-red focused Dockerized Agent regression failed before implementation
  because padded/control/path-like retained identities reached
  `POST /api/v1/agent/config-apply-result` instead of failing local decode.
- Focused Dockerized Agent regression passed after implementation:
  `TestDeliverPendingApplyResultRejectsAmbiguousRetainedJSONWithoutManagerReplay`.
- Adjacent Dockerized Agent replay/status subset passed:
  `TestDeliverPendingApplyResultRejectsAmbiguousRetainedJSONWithoutManagerReplay`,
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
