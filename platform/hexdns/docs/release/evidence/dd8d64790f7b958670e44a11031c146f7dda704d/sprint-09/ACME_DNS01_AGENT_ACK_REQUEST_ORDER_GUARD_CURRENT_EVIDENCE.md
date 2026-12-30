# ACME DNS-01 Agent Acknowledgement Request Order Guard Current Evidence

- Date: 2026-07-28
- Source commit: `464c9f9e80063bc5f67876e2e0c2b8b03f61e059`
- Related tasks: `HDNS-B0018`, `HDNS-S005`
- Scope: bounded Manager API/store ACME DNS-01 proof-chain hardening.

## Change

ACME DNS-01 retained Agent acknowledgement proof now requires
`agentAcknowledgedAt` to be canonical and not earlier than canonical
`PresentRequestedAt`. Equal timestamps remain valid because adjacent durable
markers can be recorded in the same tick, but an acknowledgement before the
original present request is contradictory proof.

Status projection now reports Agent acknowledgement-before-request retained
rows as ambiguous instead of authoritative observation proof. Store
observed-transition logic now ignores the same corrupted pending row and leaves
it unchanged without writing an observation audit.

## Expected-Red Proof

Before the implementation, the focused Dockerized regression failed because a
retained `agentAcknowledgedAt < PresentRequestedAt` proof chain was accepted:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/api/acme_dns01_test.go services/manager-api/internal/store/acme_dns01_intent_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/observed_with_Agent_acknowledgement_before_present_request|TestACMEDNS01ChallengeIntentMarkObservedRequiresAgentAcknowledgementAfterRequest' -count=1
```

Result: expected failure. The API projected `authoritative_observed` with
`AuthoritativeObserved=true`, and the store advanced the corrupted pending row
to `observed`.

## Verification

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/api/acme_dns01.go services/manager-api/internal/api/acme_dns01_test.go services/manager-api/internal/store/acme_dns01_intent.go services/manager-api/internal/store/acme_dns01_intent_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/observed_with_Agent_acknowledgement_before_present_request|TestACMEDNS01ChallengeIntentMarkObservedRequiresAgentAcknowledgementAfterRequest' -count=1
```

Result: pass.

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01(Status|Present(ReplaysRetainedPendingIntentStatuses|RejectsSameKeyRequestedReplayWithFutureProof|RejectsSameKeyExpiredIntentReplayAsPending)|Cleanup(RecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|RejectsCleanupRequestedReplayWithFutureProof)|CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured)|TestACMEDNS01.*Proof|TestACMEDNS01ChallengeIntent.*(Expire|Expired|Proof|Replay|Lifecycle|CleanupCompile|Observed|CleanupRequested|Cleaned)' -count=1
```

Result: pass after fixture proof ordering was corrected to keep cleanup replay
test data chronological under the new guard.

```sh
make test-manager
make fmt-check
make secret-scan
git diff --check
```

Result: pass before the source commit.

The HexShield integration candidate was checked after source commit
`464c9f9e80063bc5f67876e2e0c2b8b03f61e059` and failed with the expected stale
`hexdns_commit_sha` diagnostic for
`services/manager-api/internal/api/acme_dns01.go` and
`services/manager-api/internal/store/acme_dns01_intent.go`. The candidate was
then repinned to `464c9f9e80063bc5f67876e2e0c2b8b03f61e059` with
`generated_at` unchanged at `2026-07-27T09:16:14Z`. The repinned candidate
SHA-256 is
`29f84ef144e5ec2a312da81ba2efc990e7dba34a95956ed11ae337eb9c06d5dc`.

Post-source-commit cleanup audit found no project-scoped lab/HexDNS containers,
volumes, networks or images, and no `.hexdns-lab`, `.hexdns-airgap-work`, Python
cache, coverage, build, or dist artifacts.

## Remaining Gates

This is Manager API/store source-test evidence only. Production DNS/VIP
behavior, production independent observer evidence, production PostgreSQL and
PowerDNS proof, clean-target `HDNS-T0398`, external acceptance, UAT, release,
and GA remain open.
