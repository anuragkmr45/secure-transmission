# ACME DNS-01 Proof Timestamp Order Guard Current Evidence

- Date: 2026-07-28
- Source commit: `4014f66221e67cff72f1a4c6afad3f42cbfe6b2c`
- Related tasks: `HDNS-B0018`, `HDNS-S005`
- Scope: bounded Manager API/store ACME DNS-01 proof-chain hardening.

## Change

ACME DNS-01 retained proof-chain validation now rejects timestamp order that
moves backward after Agent publication. The public status serializer and durable
store proof predicates require:

- `observedAt` is not earlier than `observationPendingAt`;
- `cleanupRequestedAt` is not earlier than `observedAt`;
- `cleanupDeliveredAt` is not earlier than `cleanupRequestedAt`;
- `cleanedAt` is not earlier than `cleanupDeliveredAt`.

Equal adjacent timestamps remain valid because adjacent durable markers may be
recorded in the same clock tick. Reversed retained proof projects as ambiguous,
suppresses authoritative/cleanup observation proof, and store transitions leave
corrupted retained rows unchanged without appending success audit events.

## Expected-Red Proof

Before the implementation, the focused Dockerized regression failed because
reversed retained proof timestamps were accepted as authoritative present or
cleanup evidence:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/(observed_before_observation_pending|cleanup_requested_before_present_observation|cleanup_delivered_before_cleanup_requested|cleaned_before_cleanup_delivered)|TestACMEDNS01ChallengeIntentMarkCleanupRequestedRequiresPresentObservationTimestampOrder|TestACMEDNS01ChallengeIntentMarkCleanedRequiresCleanupTimestampOrder' -count=1
```

Result: expected failure. The API projected `authoritative_observed`,
`cleanup_intent_recorded`, `cleanup_agent_applied`, and `cleanup_observed` from
out-of-order timestamps. The store advanced a corrupted observed row to
`cleanup_requested` and a corrupted cleanup-delivered row to `cleaned`.

## Verification

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/api/acme_dns01.go services/manager-api/internal/api/acme_dns01_test.go services/manager-api/internal/store/acme_dns01_intent.go services/manager-api/internal/store/acme_dns01_intent_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/(observed_before_observation_pending|cleanup_requested_before_present_observation|cleanup_delivered_before_cleanup_requested|cleaned_before_cleanup_delivered)|TestACMEDNS01ChallengeIntentMarkCleanupRequestedRequiresPresentObservationTimestampOrder|TestACMEDNS01ChallengeIntentMarkCleanedRequiresCleanupTimestampOrder' -count=1
```

Result: pass.

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01(Status|Present(ReplaysRetainedPendingIntentStatuses|RejectsSameKeyRequestedReplayWithFutureProof|RejectsSameKeyExpiredIntentReplayAsPending)|Cleanup(RecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|RejectsCleanupRequestedReplayWithFutureProof)|CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured)|TestACMEDNS01.*Proof|TestACMEDNS01ChallengeIntent.*(Expire|Expired|Proof|Replay|Lifecycle|CleanupCompile|Observed|CleanupRequested|Cleaned)' -count=1
```

Result: pass after fixture ordering correction for retained cleanup-desired replay proof.

```sh
make test-manager
make fmt-check
python3 scripts/quality/validate_tracker.py
make docs-check
make secret-scan
git diff --check
python3 scripts/quality/update_active_execution_index.py --validate-only
python3 scripts/quality/check_hexshield_contract_candidate.py
```

Result: pass after this evidence sync.

The HexShield integration candidate was checked after source commit `4014f66221e67cff72f1a4c6afad3f42cbfe6b2c`
and failed with the expected stale `hexdns_commit_sha` diagnostic for
`services/manager-api/internal/api/acme_dns01.go` and
`services/manager-api/internal/store/acme_dns01_intent.go`. The candidate was
then repinned to `4014f66221e67cff72f1a4c6afad3f42cbfe6b2c` with `generated_at` unchanged at
`2026-07-27T09:16:14Z`. The repinned candidate SHA-256 is
`54093a007f1b007b7c533e56f15d42599bfc7fccbc3c90a54f684b948e0df2f4`.

Post-source-commit cleanup audit found no project-scoped lab/HexDNS containers,
volumes, networks or images, and no `.hexdns-lab`, `.hexdns-airgap-work`, Python
cache, coverage, build, or dist artifacts.

## Remaining Gates

This is Manager API/store source-test evidence only. Production DNS/VIP
behavior, production independent observer evidence, production PostgreSQL and
PowerDNS proof, clean-target `HDNS-T0398`, external acceptance, UAT, release,
and GA remain open.
