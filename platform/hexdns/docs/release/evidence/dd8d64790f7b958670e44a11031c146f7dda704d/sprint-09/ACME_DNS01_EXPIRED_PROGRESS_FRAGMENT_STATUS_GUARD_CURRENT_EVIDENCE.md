# ACME DNS-01 Expired Progress Fragment Status Guard Current Evidence

- Date: 2026-07-28
- Source commit: `30418f3de8257d839b79b12efd76cd1a8cd960c6`
- Related tasks: `HDNS-B0018`, `HDNS-S005`
- Scope: bounded Manager API ACME DNS-01 terminal status projection hardening.

## Change

ACME DNS-01 expired status projection now requires the same clean pending
progress proof shape used by the store before trusting retained terminal expiry
state. Expired rows with malformed desired-delivery fragments, such as
`desiredGeneration` without `deliveryID` or `deliveryID` without
`desiredGeneration`, now project as `ambiguous` and suppress delivery markers
instead of reporting terminal expiry with unproven Agent delivery metadata.

Valid expired pending progress still projects as `expired` when the terminal
failure code, reason, deadline, and progress proof are coherent.

## Expected-Red Proof

Before the implementation, the focused Dockerized Manager API status regression
failed because retained expired rows with malformed delivery fragments projected
as normal expired state:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/api/acme_dns01_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/(expired_with_desired_generation_fragment|expired_with_delivery_id_fragment)' -count=1
```

Result: expected failure. The desired-generation fragment returned
`providerStatus=expired` and exposed `DesiredGeneration=41`; the delivery-id
fragment returned `providerStatus=expired` and exposed the retained delivery
identifier.

## Verification

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/api/acme_dns01.go services/manager-api/internal/api/acme_dns01_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/(expired_with_desired_generation_fragment|expired_with_delivery_id_fragment|expired_with_retained_terminal_failure_proof)' -count=1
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
`30418f3de8257d839b79b12efd76cd1a8cd960c6` and failed with the expected stale
`hexdns_commit_sha` diagnostic for
`services/manager-api/internal/api/acme_dns01.go`. The candidate was then
repinned to `30418f3de8257d839b79b12efd76cd1a8cd960c6` with `generated_at`
unchanged at `2026-07-27T09:16:14Z`. The repinned candidate SHA-256 is
`92acb88f01f2ec7298982624cb9ee015428d6184fa12e39226b4cd0e80a383f3`, and the
candidate checker passes.

Pre-source-commit cleanup audit found no project-scoped lab/HexDNS containers,
volumes, networks or images, and no `.hexdns-lab`, `.hexdns-airgap-work`, Python
cache, coverage, build, or dist artifacts.

## Remaining Gates

This is Manager API source-test evidence only. Production DNS/VIP behavior,
production independent observer evidence, production PostgreSQL and PowerDNS
proof, clean-target `HDNS-T0398`, external acceptance, UAT, release, and GA
remain open.
