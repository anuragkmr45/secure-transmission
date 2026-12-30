---
title: Agent Apply Result Top Level Evidence Keys Current Evidence
status: current
scope: HDNS-B0013, HDNS-S005
source_commit: c0bfc2629bb41e6941175c216a862854b0d84a46
evidence_date: 2026-07-29
---

# Agent Apply Result Top Level Evidence Keys Current Evidence

Source commit `c0bfc2629bb41e6941175c216a862854b0d84a46`
makes Agent apply-result top-level `result` evidence use a closed,
source-backed key set across retained Agent replay, Manager API ingestion,
Manager store persistence, and Manager OpenAPI.

Unsupported top-level evidence such as `result.operatorNote` now fails before
Manager node state or audit mutation. The allowlist preserves the current Agent
payload and retained compatibility keys for dry-run, manifest, validation,
service, DNS probe, recovery, lease, error/reason, and `zoneWriter` evidence.

## Verification

- Focused Dockerized Manager store/API regression passed:
  `TestSeedNodeConfigApplyResultRejectsPaddedProtocolStatuses` and
  `TestAgentConfigApplyResultRejectsUnsupportedTopLevelResultEvidence`.
- Focused Dockerized Agent retained-replay regression passed:
  `TestDeliverPendingApplyResultRejectsAmbiguousRetainedJSONWithoutManagerReplay`.
- Adjacent Dockerized Manager apply-result subsets passed:
  `TestSeedNodeConfigApplyResult` and `TestAgentConfigApplyResult`.
- Adjacent Dockerized Agent replay/status subset passed:
  `TestPollOnceRetriesUnacknowledgedApplyResultWithoutReapply`,
  `TestDeliverPendingApplyResultRejectsAmbiguousRetainedJSONWithoutManagerReplay`,
  `TestDeliverPendingApplyResultRejectsUnboundRetainedDeliveryWithoutManagerReplay`,
  `TestDeliverPendingApplyResultRejectsRetainedWriterEvidenceOutsideDeliveryFenceWithoutManagerReplay`,
  and `TestPollOnceDoesNotReapplyCompletedConfigVersion`.
- `make test-agent` passed.
- `make test-manager` passed.
- Source gates before candidate repin passed: `make fmt-check`,
  `make docs-check`, `make tracker-check`, `make secret-scan`,
  `git diff --check`, and active-index validation.
- `make contract-check-strict` failed before candidate repin with the expected
  stale `hexdns_commit_sha` diagnostic for
  `services/manager-api/openapi/openapi.yaml`.
- `make contract-check-strict` passed after
  `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to source commit
  `c0bfc2629bb41e6941175c216a862854b0d84a46`.
- Repinned candidate SHA-256:
  `45ad21c19e1e100ae9e6203eeccc6be55fa2f894cbcf535dd6d95ad0e0aaf55a`.

## Hashes

- `services/agent/cmd/hexdns-agent/main.go` SHA-256:
  `9afbe054b4bd7c7c9bf4422911ca45425a77a2dc05c96b454f56b2755e96d099`
- `services/agent/cmd/hexdns-agent/main_test.go` SHA-256:
  `a7d5e62c2f281f6d3c3db06c11eff6e072436fa9b0dc677a4bb5677a5e7dbb20`
- `services/manager-api/internal/store/node_config_apply.go` SHA-256:
  `365586534a8741007a0649bf0167ac86355f702b5f03e7d97b4acff4a5cfbaa3`
- `services/manager-api/internal/store/node_delivery_test.go` SHA-256:
  `44c01fb56e700f6b01afeeba19f00a6efc90188fa608096caccee8547f7452ac`
- `services/manager-api/internal/api/node.go` SHA-256:
  `ba03a690b4b24fca0f82dc2a3283a9bee2c634263e7eb8618cd2c922230f49fb`
- `services/manager-api/internal/api/agent_apply_result_idempotency_test.go`
  SHA-256:
  `df8180f79ea3fd6bebb5517cc2a44620a16353b75684b13e652624588d33c5ed`
- `services/manager-api/openapi/openapi.yaml` SHA-256:
  `179ac240c747567254dd7f602c23ac4f6b69dacf2e25d0402fe552272b3ef5d0`

## Remaining Gates

This is bounded HDNS-B0013/S005 Agent/Manager apply-result source-test and
contract hardening only. Live production Agent mTLS reconnect, external
signing-key custody or rotation, CA rollover, revocation distribution,
rollback-resistant multi-replica state, production service-manager behavior,
clean-target HDNS-T0398, external acceptance, independent UAT, release, and GA
remain open. `HDNS-B0013` and `HDNS-S005` remain In Progress.
