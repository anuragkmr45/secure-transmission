---
title: Agent Pending Apply Dry Run Replay Guard Current Evidence
status: current
scope: HDNS-B0013, HDNS-S005
source_commit: 501a5b320b0035f7ad93f8506c81964a972210cc
evidence_date: 2026-07-29
---

# Agent Pending Apply Dry Run Replay Guard Current Evidence

Source commit `501a5b320b0035f7ad93f8506c81964a972210cc`
makes Agent retained pending apply-result replay fail closed when retained
dry-run proof contradicts the Manager-facing apply-result contract.

The Agent live path maps local `dry_run` outcomes to Manager status
`succeeded`, and Manager only accepts `succeeded` or `failed` apply-result
statuses. Retained pending replay now rejects `status:"dry_run"` locally before
contacting Manager. It also validates optional retained `result.dryRun`
metadata: the field must be boolean when present, and `dryRun:true` must be
paired with Manager status `succeeded`.

## Verification

- Expected-red focused Dockerized Agent replay regression failed before
  implementation because retained `status:"dry_run"`, failed dry-run proof, and
  non-boolean `result.dryRun` reached `POST /api/v1/agent/config-apply-result`
  instead of failing local decode.
- Focused Dockerized Agent regression passed:
  `TestDeliverPendingApplyResultRejectsAmbiguousRetainedJSONWithoutManagerReplay`.
- Adjacent Dockerized Agent replay/status subset passed:
  `TestPollOnceRetriesUnacknowledgedApplyResultWithoutReapply`,
  `TestDeliverPendingApplyResultRejectsAmbiguousRetainedJSONWithoutManagerReplay`,
  `TestDeliverPendingApplyResultRejectsUnboundRetainedDeliveryWithoutManagerReplay`,
  `TestDeliverPendingApplyResultRejectsRetainedWriterEvidenceOutsideDeliveryFenceWithoutManagerReplay`,
  and `TestPollOnceDoesNotReapplyCompletedConfigVersion`.
- `make test-agent` passed.

## Hashes

- `services/agent/cmd/hexdns-agent/main.go` SHA-256:
  `02bb942b4c061d0eb5716cdf30df4771c157cfcc70e1fcfc4831e37247a4054b`
- `services/agent/cmd/hexdns-agent/main_test.go` SHA-256:
  `e393317adfe21e00db5a6555751f3fd8dab1e9094ee1429867eab9f45bd6f30f`

## Remaining Gates

This is bounded HDNS-B0013/S005 Agent source-test anti-replay hardening only.
Live production Agent mTLS reconnect, external signing-key custody or rotation,
CA rollover, revocation distribution, rollback-resistant multi-replica state,
production service-manager behavior, clean-target HDNS-T0398, external
acceptance, independent UAT, release, and GA remain open. `HDNS-B0013` and
`HDNS-S005` remain In Progress.
