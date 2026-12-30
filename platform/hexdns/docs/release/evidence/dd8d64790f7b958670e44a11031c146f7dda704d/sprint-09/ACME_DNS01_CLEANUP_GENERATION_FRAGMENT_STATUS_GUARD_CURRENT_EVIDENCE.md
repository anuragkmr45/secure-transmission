# ACME DNS-01 Cleanup Generation Fragment Status Guard Current Evidence

- Date: 2026-07-28
- Source commit: `117a819a5406e4df673de3e8cc195e6c785b56be`
- Related tasks: `HDNS-B0018`, `HDNS-S005`
- Scope: bounded Manager API ACME DNS-01 status projection hardening.

## Change

ACME DNS-01 status projection now treats retained `cleanupGeneration` as a
future cleanup proof marker until the intent has reached `cleanup_desired` with
valid cleanup-generation proof. Retained `observed` and `cleanup_requested`
rows that already carry `cleanupGeneration` now project as `ambiguous` and
suppress cleanup-generation and delivery markers instead of reporting normal
present or cleanup progress.

This keeps public status truth aligned with the store cleanup proof-chain rule:
cleanup generation is only meaningful after a cleanup desired-state generation
has been compiled, delivered, and observed through the cleanup lane.

## Expected-Red Proof

Before the implementation, the focused Dockerized Manager API status regression
failed because retained rows with future `cleanupGeneration` projected normal
progress:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/api/acme_dns01_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/(observed_with_future_cleanup_generation_marker|cleanup_requested_with_future_cleanup_generation_marker)' -count=1
```

Result: expected failure. The `observed` row returned
`providerStatus=authoritative_observed`, `agentStatus=observed`, and
`cleanupGeneration=42`; the `cleanup_requested` row returned
`providerStatus=cleanup_intent_recorded`, `agentStatus=pending_agent_cleanup`,
and `cleanupGeneration=42`.

## Verification

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/api/acme_dns01.go services/manager-api/internal/api/acme_dns01_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/(observed_with_future_cleanup_generation_marker|cleanup_requested_with_future_cleanup_generation_marker)' -count=1
```

Result: pass.

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01(Status|Present(ReplaysRetainedPendingIntentStatuses|RejectsSameKeyRequestedReplayWithFutureProof|RejectsSameKeyExpiredIntentReplayAsPending)|Cleanup(RecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|RejectsCleanupRequestedReplayWithFutureProof)|CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured)|TestACMEDNS01.*Proof|TestACMEDNS01ChallengeIntent.*(Expire|Expired|Proof|Replay|Lifecycle|CleanupCompile|Observed|CleanupRequested|Cleaned|CleanupDelivered)' -count=1
```

Result: pass.

```sh
make test-manager
make fmt-check
make secret-scan
git diff --check
```

Result: pass before the source commit.

The HexShield integration candidate was checked after source commit
`117a819a5406e4df673de3e8cc195e6c785b56be` and failed with the expected stale
`hexdns_commit_sha` diagnostic for
`services/manager-api/internal/api/acme_dns01.go`. The candidate was then
repinned to `117a819a5406e4df673de3e8cc195e6c785b56be` with `generated_at`
unchanged at `2026-07-27T09:16:14Z`. The repinned candidate SHA-256 is
`da2ac51c862b40d2b9ae4deb185d0993c82082dd3bd1ec928c1e446ff9938f8b`, and the
candidate checker passes.

Pre-source-commit cleanup audit found no project-scoped lab/HexDNS containers,
volumes, networks or images, and no `.hexdns-lab`, `.hexdns-airgap-work`, Python
cache, coverage, build, or dist artifacts.

## Remaining Gates

This is Manager API source-test evidence only. Production DNS/VIP behavior,
production independent observer evidence, production PostgreSQL and PowerDNS
proof, clean-target `HDNS-T0398`, external acceptance, UAT, release, and GA
remain open.
