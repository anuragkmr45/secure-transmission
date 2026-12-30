# ACME DNS-01 Agent Publication Timestamp Order Guard Current Evidence

- Date: 2026-07-28
- Source commit: `e614acf977f1ae1319a5b18f40ff79135ec8baa9`
- Related tasks: `HDNS-B0018`, `HDNS-S005`
- Scope: bounded Manager API/store ACME DNS-01 proof-chain hardening.

## Change

ACME DNS-01 Agent-publication proof now requires `observationPendingAt` to be
canonical and not earlier than `agentAcknowledgedAt`. Equal timestamps remain
valid because adjacent durable markers can be recorded in the same tick, but a
retained proof chain that moves backward in time is contradictory.

Status projection now reports out-of-order Agent publication timestamps as
ambiguous instead of authoritative observation proof. Store observed-transition
logic now ignores the same corrupted pending row and leaves it unchanged without
writing an observation audit.

## Expected-Red Proof

Before the implementation, the focused Dockerized regression failed because
retained `observationPendingAt < agentAcknowledgedAt` was accepted as Agent
publication proof:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/observed_with_observation_pending_before_Agent_acknowledgement|TestACMEDNS01ChallengeIntentMarkObservedRequiresAgentPublicationTimestampOrder' -count=1
```

Result: expected failure. The API projected `authoritative_observed` with
`AuthoritativeObserved=true`, and the store advanced the corrupted pending row
to `observed`.

## Verification

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/api/acme_dns01.go services/manager-api/internal/api/acme_dns01_test.go services/manager-api/internal/store/acme_dns01_intent.go services/manager-api/internal/store/acme_dns01_intent_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/observed_with_observation_pending_before_Agent_acknowledgement|TestACMEDNS01ChallengeIntentMarkObservedRequiresAgentPublicationTimestampOrder' -count=1
```

Result: pass.

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01(Status|Present(ReplaysRetainedPendingIntentStatuses|RejectsSameKeyRequestedReplayWithFutureProof|RejectsSameKeyExpiredIntentReplayAsPending)|Cleanup(RecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|RejectsCleanupRequestedReplayWithFutureProof)|CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured)|TestACMEDNS01.*Proof|TestACMEDNS01ChallengeIntent.*(Expire|Expired|Proof|Replay|Lifecycle|CleanupCompile|Observed)' -count=1
```

Result: pass.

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

The HexShield integration candidate was checked after source commit `e614acf977f1ae1319a5b18f40ff79135ec8baa9`
and failed with the expected stale `hexdns_commit_sha` diagnostic for
`services/manager-api/internal/api/acme_dns01.go` and
`services/manager-api/internal/store/acme_dns01_intent.go`. The candidate was
then repinned to `e614acf977f1ae1319a5b18f40ff79135ec8baa9` with `generated_at` unchanged at
`2026-07-27T09:16:14Z`. The repinned candidate SHA-256 is
`b7b110a32fd8f8ea42ee2e3d1342c297499ee8987452c81fbf65b9df26a3e199`.

Post-source-commit cleanup audit found no project-scoped lab/HexDNS containers,
volumes, networks or images, and no `.hexdns-lab`, `.hexdns-airgap-work`, Python
cache, coverage, build, or dist artifacts.

## Remaining Gates

This is Manager API/store source-test evidence only. Production DNS/VIP
behavior, production independent observer evidence, production PostgreSQL and
PowerDNS proof, clean-target `HDNS-T0398`, external acceptance, UAT, release,
and GA remain open.
