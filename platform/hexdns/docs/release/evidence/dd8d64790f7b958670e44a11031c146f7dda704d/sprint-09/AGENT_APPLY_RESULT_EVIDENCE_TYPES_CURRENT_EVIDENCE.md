---
title: Agent Apply Result Evidence Types Current Evidence
status: current
scope: HDNS-B0013, HDNS-S005
source_commit: 70d7d4b6d1240889bcb13944e5cc4f51fc71e647
evidence_date: 2026-07-29
---

# Agent Apply Result Evidence Types Current Evidence

Source commit `70d7d4b6d1240889bcb13944e5cc4f51fc71e647` makes
top-level Agent apply-result `result` evidence reject type contradictions across
retained Agent replay, Manager API ingestion, Manager store persistence, and
Manager OpenAPI.

Unsupported shapes such as `result.leased: "true"`,
`result.serviceReload: {"status":"skipped"}`, scalar `result.servicePlan`, or
scalar service-action entries now fail before Manager node state or audit
mutation. The guard preserves the current Agent payload shapes, including
object `validation` and `servicePlan` evidence plus nullable object-array
service and DNS probe evidence.

## Verification

- Focused Dockerized Manager store/API regressions passed:
  `TestSeedNodeConfigApplyResultRejectsPaddedProtocolStatuses` and
  `TestAgentConfigApplyResultRejectsUnsupportedResultEvidenceTypes`.
- Focused Dockerized Agent retained-replay regression passed:
  `TestDeliverPendingApplyResultRejectsAmbiguousRetainedJSONWithoutManagerReplay`.
- Adjacent Dockerized Manager apply-result subsets passed:
  `TestSeedNodeConfigApplyResult` and `TestAgentConfigApplyResult`.
- Adjacent Dockerized Agent replay/status subset passed:
  `TestPollOnceRetriesUnacknowledgedApplyResultWithoutReapply`,
  `TestDeliverPendingApplyResultRejectsAmbiguousRetainedJSONWithoutManagerReplay`,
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
  `70d7d4b6d1240889bcb13944e5cc4f51fc71e647`.
- Repinned candidate SHA-256:
  `0d06313b0ab79f386c665aae8bde96f1d3d2f054e9f1dd8b0296945abd5e75f1`.

## Hashes

- `services/agent/cmd/hexdns-agent/main.go` SHA-256:
  `ab55120b005867bf700d582063c89d101aacce8d231c3ea81df3508193c04acd`
- `services/agent/cmd/hexdns-agent/main_test.go` SHA-256:
  `0589b30cfbf8ada66b9fbbd4bd7a744144d56a81bb7b0b0e5a092658477efb16`
- `services/manager-api/internal/store/node_config_apply.go` SHA-256:
  `6b646e675955d1ace06137d36c8a921748f77648a699990ad3482120d07d6dc0`
- `services/manager-api/internal/store/node_delivery_test.go` SHA-256:
  `6dd11f58d76773ea9c1c9cd254d9b7fb7b9392f8698b4210afb93b2d5a7e8820`
- `services/manager-api/internal/api/node.go` SHA-256:
  `52ca869be8ffee474009768d2ae8862eb6846becf8bea161b3afd9bb044059b8`
- `services/manager-api/internal/api/agent_apply_result_idempotency_test.go`
  SHA-256:
  `ba3e41d07c718401370b46106dcdba2f36501ced756d2301c25ea86ce954e31b`
- `services/manager-api/openapi/openapi.yaml` SHA-256:
  `946d2c96d004e0c7bc1bbc64af9961389ac3f2879eaa659f12d887b2d1e3623b`

## Remaining Gates

This is bounded HDNS-B0013/S005 Agent/Manager apply-result source-test and
contract hardening only. Live production Agent mTLS reconnect, external
signing-key custody or rotation, CA rollover, revocation distribution,
rollback-resistant multi-replica state, production service-manager behavior,
clean-target HDNS-T0398, external acceptance, independent UAT, release, and GA
remain open. `HDNS-B0013` and `HDNS-S005` remain In Progress.
