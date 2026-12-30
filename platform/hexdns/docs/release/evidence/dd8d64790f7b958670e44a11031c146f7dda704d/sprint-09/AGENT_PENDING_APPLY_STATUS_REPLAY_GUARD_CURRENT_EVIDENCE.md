---
title: Agent Pending Apply Status Replay Guard Current Evidence
status: current
scope: HDNS-B0013, HDNS-S005
source_commit: 71233e63b76fc0976df838fe729924bee6a1bac6
evidence_date: 2026-07-29
---

# Agent Pending Apply Status Replay Guard Current Evidence

Source commit `71233e63b76fc0976df838fe729924bee6a1bac6` makes the Agent
reject locally retained pending apply results whose `status` is not exactly
`succeeded`, `failed`, or `dry_run` before replaying them to Manager.
Corrupted retained status values such as `verified` or padded ` succeeded `
now fail at local decode time instead of causing a Manager POST during startup
retry.

This keeps Agent anti-replay and retained-state custody aligned with the live
apply-result status vocabulary.

Later retained replay guards preserve this status boundary and extend local
retained apply-result replay validation to metadata sub-statuses, certificate
fingerprints, lifecycle timestamps, delivery identity fields and retained
delivery-inbox binding.

## Verification

- Expected-red focused Dockerized Agent regression failed before implementation
  because unsupported and padded retained `status` values reached
  `POST /api/v1/agent/config-apply-result`.
- Focused Dockerized Agent regression passed after implementation:
  `TestDeliverPendingApplyResultRejectsAmbiguousRetainedJSONWithoutManagerReplay/(unsupported_retained_status|padded_retained_status)`.
- Adjacent Dockerized Agent replay/status subset passed:
  `TestDeliverPendingApplyResultRejectsAmbiguousRetainedJSONWithoutManagerReplay`,
  `TestPollOnceRetriesPendingApplyResultBeforeFetchingDesiredState`,
  `TestAgentConfigApplyResultValidatesTopLevelStatusBeforeClaim`, and
  `TestPollOnceDoesNotRepeatDryRunOrLeavePendingApply`.
- `make test-agent` passed.
- Standard source gates passed: `make fmt-check`, `make secret-scan`,
  `git diff --check`, active-index validation, and
  `make contract-check-strict`.
- `make contract-check-strict` included the HexShield candidate checker and
  passed without an integration-candidate repin.

## Hashes

- `services/agent/cmd/hexdns-agent/main.go` SHA-256:
  `be3adb0963fa79ce370d9936b1eb979e4836ac0a8c2e28ff75817522b04e4017`
- `services/agent/cmd/hexdns-agent/main_test.go` SHA-256:
  `96523697229090b7db9cfebf574a5dd364c825cf238fbf714b950d18151ed6e0`

## Cleanup

Pre-source-commit cleanup audit found no generated cache files and no
project-scoped HexDNS/HexShield/lab/Manager/PowerDNS/dnsdist/ACME/Postgres
Docker containers, volumes, or networks.

## Remaining Gates

This is bounded HDNS-B0013/S005 Agent source-test anti-replay hardening only.
Live production Agent mTLS reconnect, external signing-key custody or rotation,
CA rollover, revocation distribution, rollback-resistant multi-replica state,
production service-manager behavior, clean-target HDNS-T0398, external
acceptance, independent UAT, release, and GA remain open. `HDNS-B0013` and
`HDNS-S005` remain In Progress.
