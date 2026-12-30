---
title: Manager Agent Apply Dry Run Evidence Guard Current Evidence
status: current
scope: HDNS-B0013, HDNS-S005
source_commit: ddc5a37907d58f0e3e972bdba4776f0afb5878a2
evidence_date: 2026-07-29
---

# Manager Agent Apply Dry Run Evidence Guard Current Evidence

Source commit `ddc5a37907d58f0e3e972bdba4776f0afb5878a2`
makes Manager Agent apply-result ingestion reject dry-run proof that
contradicts the persisted Manager-facing apply-result contract.

The Manager API now rejects optional `result.dryRun` evidence unless the field
is boolean, and `dryRun:true` must be paired with Manager status `succeeded`.
The SeedStore and PostgresStore enforce the same boundary before matching
delivery claims, persisting apply results, mutating node state, or writing audit
events.

## Verification

- Expected-red focused Dockerized Manager regression failed before
  implementation because SeedStore accepted non-boolean `result.dryRun` and
  failed-status `dryRun:true` evidence, while the Agent apply-result API
  returned HTTP 200 and retained both malformed live submissions.
- Focused Dockerized Manager regression passed:
  `TestSeedNodeConfigApplyResultRejectsPaddedProtocolStatuses` and
  `TestAgentConfigApplyResultRejectsDryRunEvidenceContradictions`.
- Adjacent Dockerized Manager apply-result subsets passed:
  `TestSeedNodeConfigApplyResult` and `TestAgentConfigApplyResult`.
- `make test-manager` passed.

## Hashes

- `services/manager-api/internal/store/node_config_apply.go` SHA-256:
  `2a90d931007ed102ebbde6dadb91a01fa69d7608dac11b373ae4a7ec70b23f19`
- `services/manager-api/internal/store/node_seed.go` SHA-256:
  `2499d1d936f454d1221dbd692ee04ca25894d531a91e6fd4becf48a8fad05f4a`
- `services/manager-api/internal/store/node_postgres.go` SHA-256:
  `9d78e999700aafe62dd2c44e228178254308d83527b2defdc9ce152e5dfc8ca8`
- `services/manager-api/internal/store/node_delivery_test.go` SHA-256:
  `661907e6dac7d1148ad6ff643af8d83e7d0a2ceadcb0a52345d05b27d30a33a2`
- `services/manager-api/internal/api/node.go` SHA-256:
  `fc6628daceef0f7ed087c0c801e399772f6621615d2b47f279ad9c975f542973`
- `services/manager-api/internal/api/agent_apply_result_idempotency_test.go`
  SHA-256:
  `8ccbada70ed97151dab3adf9a0f6ab7144605d3ad5931fec65f6232d86ba14f2`

## Remaining Gates

This is bounded HDNS-B0013/S005 Manager API/store source-test hardening only.
Live production Agent mTLS reconnect, external signing-key custody or rotation,
CA rollover, revocation distribution, rollback-resistant multi-replica state,
production service-manager behavior, clean-target HDNS-T0398, external
acceptance, independent UAT, release, and GA remain open. `HDNS-B0013` and
`HDNS-S005` remain In Progress.
